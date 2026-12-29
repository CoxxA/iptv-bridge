package ipoe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/proto"
	"github.com/CoxxA/iptv-bridge/internal/proto/igmp"
	"github.com/CoxxA/iptv-bridge/internal/proto/vlan"
)

const (
	dhcpMagicCookie uint32 = 0x63825363

	dhcpDiscover uint8 = 1
	dhcpOffer    uint8 = 2
	dhcpRequest  uint8 = 3
	dhcpAck      uint8 = 5
	dhcpNak      uint8 = 6
	dhcpRelease  uint8 = 7

	optSubnetMask      uint8 = 1
	optRouter          uint8 = 3
	optDNS             uint8 = 6
	optHostname        uint8 = 12
	optRequestedIP     uint8 = 50
	optLeaseTime       uint8 = 51
	optMsgType         uint8 = 53
	optServerID        uint8 = 54
	optParamReqList    uint8 = 55
	optRenewalTime     uint8 = 58
	optRebindingTime   uint8 = 59
	optVendorClassID   uint8 = 60
	optClientID        uint8 = 61
	optClasslessRoute  uint8 = 121
	optMSClasslessRt   uint8 = 249
	optEnd             uint8 = 255
)

var (
	broadcastMAC     = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	defaultParamList = []byte{1, 3, 6, 15, 28, 33, 51, 58, 59, 121, 249}
)

func init() {
	proto.RegisterDialer("ipoe", func(cfg *config.Config, stbMAC net.HardwareAddr) (proto.Dialer, error) {
		return New(cfg, stbMAC)
	})
}

type state int

const (
	stInit state = iota
	stSelecting
	stRequesting
	stBound
	stRenewing
)

func (s state) String() string {
	switch s {
	case stInit:
		return "init"
	case stSelecting:
		return "discovering"
	case stRequesting:
		return "requesting"
	case stBound:
		return "open"
	case stRenewing:
		return "renewing"
	default:
		return "unknown"
	}
}

// DHCPMessage holds parsed BOOTP/DHCPv4 fields and raw option map.
type DHCPMessage struct {
	Op      uint8
	XID     uint32
	YiAddr  net.IP
	SiAddr  net.IP
	ChAddr  net.HardwareAddr
	MsgType uint8
	Options map[uint8][]byte
}

// ParseDHCP decodes a DHCPv4 UDP payload (starting at BOOTP op byte).
func ParseDHCP(b []byte) (*DHCPMessage, bool) {
	if len(b) < 240 {
		return nil, false
	}
	if binary.BigEndian.Uint32(b[236:240]) != dhcpMagicCookie {
		return nil, false
	}
	msg := &DHCPMessage{
		Op:      b[0],
		XID:     binary.BigEndian.Uint32(b[4:8]),
		YiAddr:  net.IPv4(b[16], b[17], b[18], b[19]).To4(),
		SiAddr:  net.IPv4(b[20], b[21], b[22], b[23]).To4(),
		ChAddr:  append(net.HardwareAddr(nil), b[28:34]...),
		Options: make(map[uint8][]byte),
	}
	for i := 240; i < len(b); {
		code := b[i]
		if code == 0 {
			i++
			continue
		}
		if code == optEnd {
			break
		}
		if i+2 > len(b) {
			break
		}
		olen := int(b[i+1])
		if i+2+olen > len(b) {
			break
		}
		val := append([]byte(nil), b[i+2:i+2+olen]...)
		// RFC 3396 option concatenation if repeated
		msg.Options[code] = append(msg.Options[code], val...)
		i += 2 + olen
	}
	if mt, ok := msg.Options[optMsgType]; ok && len(mt) == 1 {
		msg.MsgType = mt[0]
	}
	return msg, true
}

// ParseClasslessRoutes decodes RFC 3442 Option 121 / Microsoft Option 249 static routes.
func ParseClasslessRoutes(data []byte) []proto.StaticRoute {
	var routes []proto.StaticRoute
	for i := 0; i < len(data); {
		prefixLen := int(data[i])
		i++
		if prefixLen > 32 {
			break
		}
		sigBytes := (prefixLen + 7) / 8
		if i+sigBytes+4 > len(data) {
			break
		}
		var dest [4]byte
		copy(dest[:sigBytes], data[i:i+sigBytes])
		i += sigBytes
		gw := net.IPv4(data[i], data[i+1], data[i+2], data[i+3]).To4()
		i += 4
		routes = append(routes, proto.StaticRoute{
			Destination: net.IPNet{
				IP:   net.IPv4(dest[0], dest[1], dest[2], dest[3]).To4(),
				Mask: net.CIDRMask(prefixLen, 32),
			},
			Gateway: gw,
		})
	}
	return routes
}

// WrapUDPIPv4 wraps a DHCP payload inside IPv4 + UDP (68 -> 67) with valid checksums.
func WrapUDPIPv4(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	s4 := srcIP.To4()
	d4 := dstIP.To4()
	if s4 == nil {
		s4 = net.IPv4zero.To4()
	}
	if d4 == nil {
		d4 = net.IPv4bcast.To4()
	}
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)

	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0x2468)
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], s4)
	copy(pkt[16:20], d4)
	binary.BigEndian.PutUint16(pkt[10:12], igmp.Checksum(pkt[0:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)

	// UDP checksum over IPv4 pseudo-header + UDP header + payload
	pseudo := make([]byte, 12+udpLen)
	copy(pseudo[0:4], s4)
	copy(pseudo[4:8], d4)
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(udpLen))
	copy(pseudo[12:], pkt[20:])
	cs := igmp.Checksum(pseudo)
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[26:28], cs)
	return pkt
}

// Dialer implements a universal user-space DHCPv4/IPoE client with Option 60/12/55/61/121/249 support.
type Dialer struct {
	mu           sync.Mutex
	cfg          config.IPoEConfig
	acceptRoutes bool
	encoder      Option60Encoder
	stbMAC       net.HardwareAddr
	send         proto.FrameSender
	cb           proto.Callbacks
	st           state
	xid          uint32
	offeredIP    net.IP
	serverID     net.IP
	serverMAC    net.HardwareAddr
	myIP         net.IP
	myMask       net.IPMask
	gateway      net.IP
	gwMAC        net.HardwareAddr
	leaseTime    time.Duration
	renewAt      time.Time
	expireAt     time.Time
	lastAction   time.Time
	connectedAt  *time.Time
	reconnects   uint64
	lastErr      string
	runCtx       context.Context
	cancel       context.CancelFunc
}

func New(cfg *config.Config, stbMAC net.HardwareAddr) (*Dialer, error) {
	enc, err := GetEncoder(cfg.Auth.IPoE.Option60Encoder)
	if err != nil {
		return nil, err
	}
	return &Dialer{
		cfg:          cfg.Auth.IPoE,
		acceptRoutes: cfg.Routing.AcceptDHCPRoutes,
		encoder:      enc,
		stbMAC:       append(net.HardwareAddr(nil), stbMAC...),
		gwMAC:        append(net.HardwareAddr(nil), broadcastMAC...),
	}, nil
}

func (d *Dialer) Name() string { return "ipoe" }

func (d *Dialer) logf(level, format string, args ...any) {
	if d.cb.OnLog != nil {
		d.cb.OnLog(level, fmt.Sprintf(format, args...))
	}
}

func (d *Dialer) Start(ctx context.Context, send proto.FrameSender, cb proto.Callbacks) error {
	d.mu.Lock()
	d.send = send
	d.cb = cb
	d.st = stInit
	runCtx, cancel := context.WithCancel(ctx)
	d.runCtx = runCtx
	d.cancel = cancel
	d.mu.Unlock()

	d.tick(time.Now())
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case now := <-ticker.C:
				d.tick(now)
			}
		}
	}()
	return nil
}

func (d *Dialer) newXID() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	x := binary.BigEndian.Uint32(b[:])
	if x == 0 {
		x = 0x51a7b001
	}
	return x
}

func (d *Dialer) buildDHCPPayload(ctx context.Context, msgType uint8, ciaddr, reqIP, srvID net.IP) ([]byte, error) {
	buf := make([]byte, 240, 576)
	buf[0] = 1 // BOOTREQUEST
	buf[1] = 1 // Ethernet
	buf[2] = 6 // MAC length
	binary.BigEndian.PutUint32(buf[4:8], d.xid)
	// Broadcast flag when we don't yet have a unicast lease
	if ciaddr == nil || ciaddr.Equal(net.IPv4zero) {
		binary.BigEndian.PutUint16(buf[10:12], 0x8000)
	} else {
		copy(buf[12:16], ciaddr.To4())
	}
	copy(buf[28:34], d.stbMAC)
	binary.BigEndian.PutUint32(buf[236:240], dhcpMagicCookie)

	appendOpt := func(code uint8, val []byte) {
		if len(val) == 0 || len(val) > 255 {
			return
		}
		buf = append(buf, code, byte(len(val)))
		buf = append(buf, val...)
	}

	appendOpt(optMsgType, []byte{msgType})

	// Option 61: Client Identifier
	if strings.TrimSpace(d.cfg.ClientID) != "" {
		if cid, err := config.ParseHexOrASCII(d.cfg.ClientID); err == nil && len(cid) > 0 {
			appendOpt(optClientID, cid)
		}
	} else {
		cid := append([]byte{0x01}, d.stbMAC...)
		appendOpt(optClientID, cid)
	}

	// Option 60: Vendor Class Identifier via pluggable encoder
	if opt60, err := d.encoder.Encode(ctx, d.cfg, d.stbMAC); err != nil {
		return nil, err
	} else if len(opt60) > 0 {
		appendOpt(optVendorClassID, opt60)
	}

	// Option 12: Hostname
	if strings.TrimSpace(d.cfg.Hostname) != "" {
		appendOpt(optHostname, []byte(d.cfg.Hostname))
	}

	if reqIP != nil && !reqIP.Equal(net.IPv4zero) {
		appendOpt(optRequestedIP, reqIP.To4())
	}
	if srvID != nil && !srvID.Equal(net.IPv4zero) {
		appendOpt(optServerID, srvID.To4())
	}

	// Option 55: Parameter Request List
	if strings.TrimSpace(d.cfg.ParamReqList) != "" {
		prlStr := d.cfg.ParamReqList
		if !strings.HasPrefix(strings.ToLower(prlStr), "hex:") {
			prlStr = "hex:" + prlStr
		}
		if prl, err := config.ParseHexOrASCII(prlStr); err == nil && len(prl) > 0 {
			appendOpt(optParamReqList, prl)
		}
	} else {
		appendOpt(optParamReqList, defaultParamList)
	}

	// Extra raw DHCP options in deterministic order
	if len(d.cfg.ExtraOptions) > 0 {
		codes := make([]int, 0, len(d.cfg.ExtraOptions))
		for c := range d.cfg.ExtraOptions {
			codes = append(codes, int(c))
		}
		sort.Ints(codes)
		for _, c := range codes {
			if raw, err := config.ParseHexOrASCII(d.cfg.ExtraOptions[uint8(c)]); err == nil && len(raw) > 0 {
				appendOpt(uint8(c), raw)
			}
		}
	}

	buf = append(buf, optEnd)
	if len(buf) < 300 {
		buf = append(buf, make([]byte, 300-len(buf))...)
	}
	return buf, nil
}

func (d *Dialer) sendDiscoverLocked(now time.Time) {
	d.xid = d.newXID()
	payload, err := d.buildDHCPPayload(d.runCtx, dhcpDiscover, nil, nil, nil)
	if err != nil {
		d.lastErr = err.Error()
		d.logf("error", "IPoE Option 60 encode failed: %v", err)
		d.lastAction = now
		return
	}
	ipPkt := WrapUDPIPv4(net.IPv4zero, net.IPv4bcast, 68, 67, payload)
	_ = d.send(vlan.EtherTypeIPv4, broadcastMAC, ipPkt)
	d.st = stSelecting
	d.lastAction = now
	d.logf("info", "IPoE DHCP DISCOVER sent (xid=0x%08x, encoder=%s)", d.xid, d.encoder.Name())
}

func (d *Dialer) sendRequestLocked(now time.Time, renew bool) {
	var ciaddr, reqIP, srvID net.IP
	dstIP := net.IPv4bcast
	dstMAC := broadcastMAC
	if renew && d.myIP != nil {
		ciaddr = d.myIP
		if d.serverID != nil {
			dstIP = d.serverID
		}
		if len(d.serverMAC) == 6 {
			dstMAC = d.serverMAC
		}
	} else {
		reqIP = d.offeredIP
		srvID = d.serverID
	}
	payload, err := d.buildDHCPPayload(d.runCtx, dhcpRequest, ciaddr, reqIP, srvID)
	if err != nil {
		d.lastErr = err.Error()
		d.logf("error", "IPoE DHCP REQUEST build failed: %v", err)
		d.lastAction = now
		return
	}
	srcIP := net.IPv4zero
	if renew && d.myIP != nil {
		srcIP = d.myIP
	}
	ipPkt := WrapUDPIPv4(srcIP, dstIP, 68, 67, payload)
	_ = d.send(vlan.EtherTypeIPv4, dstMAC, ipPkt)
	d.lastAction = now
	if renew {
		d.st = stRenewing
		d.logf("info", "IPoE DHCP RENEW sent for %s", d.myIP)
	} else {
		d.st = stRequesting
		d.logf("info", "IPoE DHCP REQUEST sent for %s (server %s)", d.offeredIP, d.serverID)
	}
}

func (d *Dialer) sendARPRequestLocked(targetIP net.IP) {
	if d.send == nil || d.myIP == nil || targetIP == nil {
		return
	}
	arp := make([]byte, 28)
	binary.BigEndian.PutUint16(arp[0:2], 1)      // Ethernet
	binary.BigEndian.PutUint16(arp[2:4], 0x0800) // IPv4
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], 1) // Request
	copy(arp[8:14], d.stbMAC)
	copy(arp[14:18], d.myIP.To4())
	copy(arp[24:28], targetIP.To4())
	_ = d.send(vlan.EtherTypeARP, broadcastMAC, arp)
}

func (d *Dialer) tick(now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	switch d.st {
	case stInit:
		d.sendDiscoverLocked(now)
	case stSelecting:
		if now.Sub(d.lastAction) >= 4*time.Second {
			d.sendDiscoverLocked(now)
		}
	case stRequesting:
		if now.Sub(d.lastAction) >= 6*time.Second {
			d.logf("warn", "IPoE DHCP REQUEST timeout, restarting discovery")
			d.sendDiscoverLocked(now)
		}
	case stBound:
		if !d.renewAt.IsZero() && !now.Before(d.renewAt) {
			d.sendRequestLocked(now, true)
		}
	case stRenewing:
		if !d.expireAt.IsZero() && !now.Before(d.expireAt) {
			d.logf("warn", "IPoE DHCP lease expired, restarting discovery")
			d.reconnects++
			d.sendDiscoverLocked(now)
		} else if now.Sub(d.lastAction) >= 5*time.Second {
			d.sendRequestLocked(now, true)
		}
	}
}

func (d *Dialer) HandleFrame(etherType uint16, src, dst net.HardwareAddr, payload []byte) {
	if bytes.Equal(src, d.stbMAC) {
		return
	}
	// Handle ARP replies & requests for our IPoE IP
	if etherType == vlan.EtherTypeARP && len(payload) >= 28 {
		op := binary.BigEndian.Uint16(payload[6:8])
		senderIP := net.IPv4(payload[14], payload[15], payload[16], payload[17]).To4()
		targetIP := net.IPv4(payload[24], payload[25], payload[26], payload[27]).To4()
		d.mu.Lock()
		if op == 2 && d.gateway != nil && senderIP.Equal(d.gateway) {
			d.gwMAC = append(net.HardwareAddr(nil), src...)
		} else if op == 1 && d.myIP != nil && targetIP.Equal(d.myIP) && d.send != nil {
			// Reply to ISP gateway ARP probe for our leased IP
			rep := make([]byte, 28)
			binary.BigEndian.PutUint16(rep[0:2], 1)
			binary.BigEndian.PutUint16(rep[2:4], 0x0800)
			rep[4], rep[5] = 6, 4
			binary.BigEndian.PutUint16(rep[6:8], 2) // Reply
			copy(rep[8:14], d.stbMAC)
			copy(rep[14:18], d.myIP.To4())
			copy(rep[18:24], payload[8:14])
			copy(rep[24:28], senderIP)
			_ = d.send(vlan.EtherTypeARP, src, rep)
		}
		d.mu.Unlock()
		return
	}

	if etherType != vlan.EtherTypeIPv4 || len(payload) < 20 {
		return
	}
	ihl := int(payload[0]&0x0f) * 4
	if ihl < 20 || len(payload) < ihl {
		return
	}

	// Intercept DHCP responses (UDP 67 -> 68)
	if payload[9] == 17 && len(payload) >= ihl+8 {
		sport := binary.BigEndian.Uint16(payload[ihl : ihl+2])
		dport := binary.BigEndian.Uint16(payload[ihl+2 : ihl+4])
		if sport == 67 && dport == 68 {
			if msg, ok := ParseDHCP(payload[ihl+8:]); ok && bytes.Equal(msg.ChAddr, d.stbMAC) {
				d.handleDHCP(src, msg)
				return
			}
		}
	}

	d.mu.Lock()
	bound := d.st == stBound || d.st == stRenewing
	onIP := d.cb.OnIPv4Receive
	d.mu.Unlock()
	if bound && onIP != nil {
		if !bytes.Equal(dst, d.stbMAC) && (payload[16]&0xf0) != 0xe0 {
			return
		}
		ipLen := int(binary.BigEndian.Uint16(payload[2:4]))
		if ipLen >= 20 && ipLen <= len(payload) {
			onIP(payload[:ipLen])
		} else {
			onIP(payload)
		}
	}
}

func (d *Dialer) handleDHCP(srcMAC net.HardwareAddr, msg *DHCPMessage) {
	now := time.Now()
	d.mu.Lock()
	if msg.XID != d.xid {
		d.mu.Unlock()
		return
	}
	switch msg.MsgType {
	case dhcpOffer:
		if d.st != stSelecting {
			d.mu.Unlock()
			return
		}
		d.offeredIP = append(net.IP(nil), msg.YiAddr...)
		if sid, ok := msg.Options[optServerID]; ok && len(sid) == 4 {
			d.serverID = net.IPv4(sid[0], sid[1], sid[2], sid[3]).To4()
		} else {
			d.serverID = append(net.IP(nil), msg.SiAddr...)
		}
		d.serverMAC = append(net.HardwareAddr(nil), srcMAC...)
		d.sendRequestLocked(now, false)
		d.mu.Unlock()

	case dhcpAck:
		d.myIP = append(net.IP(nil), msg.YiAddr...)
		d.myMask = net.CIDRMask(24, 32)
		if m, ok := msg.Options[optSubnetMask]; ok && len(m) == 4 {
			d.myMask = net.IPv4Mask(m[0], m[1], m[2], m[3])
		}
		if r, ok := msg.Options[optRouter]; ok && len(r) >= 4 {
			d.gateway = net.IPv4(r[0], r[1], r[2], r[3]).To4()
		}
		if sid, ok := msg.Options[optServerID]; ok && len(sid) == 4 {
			d.serverID = net.IPv4(sid[0], sid[1], sid[2], sid[3]).To4()
		}
		d.serverMAC = append(net.HardwareAddr(nil), srcMAC...)
		d.gwMAC = append(net.HardwareAddr(nil), srcMAC...)

		leaseSec := uint32(3600)
		if l, ok := msg.Options[optLeaseTime]; ok && len(l) == 4 {
			leaseSec = binary.BigEndian.Uint32(l)
		}
		d.leaseTime = time.Duration(leaseSec) * time.Second
		renewDur := d.leaseTime / 2
		if t1, ok := msg.Options[optRenewalTime]; ok && len(t1) == 4 {
			renewDur = time.Duration(binary.BigEndian.Uint32(t1)) * time.Second
		}
		d.renewAt = now.Add(renewDur)
		d.expireAt = now.Add(d.leaseTime)

		var extraRoutes []proto.StaticRoute
		if d.acceptRoutes {
			if raw121, ok := msg.Options[optClasslessRoute]; ok {
				extraRoutes = append(extraRoutes, ParseClasslessRoutes(raw121)...)
			}
			if raw249, ok := msg.Options[optMSClasslessRt]; ok {
				extraRoutes = append(extraRoutes, ParseClasslessRoutes(raw249)...)
			}
		}
		var dns []net.IP
		if rawDNS, ok := msg.Options[optDNS]; ok {
			for i := 0; i+4 <= len(rawDNS); i += 4 {
				dns = append(dns, net.IPv4(rawDNS[i], rawDNS[i+1], rawDNS[i+2], rawDNS[i+3]).To4())
			}
		}

		wasBound := d.st == stBound || d.st == stRenewing
		d.st = stBound
		d.lastErr = ""
		t := now
		if !wasBound {
			d.connectedAt = &t
		}
		if d.gateway != nil {
			d.sendARPRequestLocked(d.gateway)
		}
		info := proto.SessionInfo{
			IP:          append(net.IP(nil), d.myIP...),
			Mask:        d.myMask,
			Gateway:     append(net.IP(nil), d.gateway...),
			PeerMAC:     append(net.HardwareAddr(nil), d.gwMAC...),
			DNS:         dns,
			ExtraRoutes: extraRoutes,
			LeaseTime:   d.leaseTime,
		}
		cb := d.cb.OnUp
		d.logf("info", "IPoE DHCP ACK! IP=%s gw=%v lease=%s dhcp_routes=%d", d.myIP, d.gateway, d.leaseTime, len(extraRoutes))
		d.mu.Unlock()
		if cb != nil {
			cb(info)
		}

	case dhcpNak:
		d.logf("warn", "IPoE DHCP NAK received, restarting discovery")
		d.lastErr = "dhcp nak"
		d.sendDiscoverLocked(now)
		d.mu.Unlock()

	default:
		d.mu.Unlock()
	}
}

func (d *Dialer) SendIPv4(ipPacket []byte) error {
	if len(ipPacket) < 20 {
		return nil
	}
	d.mu.Lock()
	if d.st != stBound && d.st != stRenewing {
		d.mu.Unlock()
		return nil
	}
	send := d.send
	dst := d.gwMAC
	d.mu.Unlock()
	if send == nil {
		return nil
	}
	if ipPacket[16]&0xf0 == 0xe0 {
		dst = net.HardwareAddr{0x01, 0x00, 0x5e, ipPacket[17] & 0x7f, ipPacket[18], ipPacket[19]}
	}
	return send(vlan.EtherTypeIPv4, dst, ipPacket)
}

func (d *Dialer) Reconnect() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reconnects++
	d.logf("info", "IPoE manual renew/rediscover requested")
	d.sendDiscoverLocked(time.Now())
}

func (d *Dialer) Status() proto.DialerStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := proto.DialerStatus{
		Mode:          "ipoe",
		State:         d.st.String(),
		ConnectedAt:   d.connectedAt,
		Reconnects:    d.reconnects,
		LastError:     d.lastErr,
		LeaseDuration: d.leaseTime,
	}
	if d.myIP != nil {
		st.IP = d.myIP.String()
	}
	if d.gateway != nil {
		st.Gateway = d.gateway.String()
	}
	if len(d.gwMAC) == 6 {
		st.PeerMAC = d.gwMAC.String()
	}
	return st
}

func (d *Dialer) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel != nil {
		d.cancel()
	}
	return nil
}
