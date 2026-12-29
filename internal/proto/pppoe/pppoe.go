package pppoe

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/proto"
	"github.com/CoxxA/iptv-bridge/internal/proto/vlan"
)

const (
	codePADI uint8 = 0x09
	codePADO uint8 = 0x07
	codePADR uint8 = 0x19
	codePADS uint8 = 0x65
	codePADT uint8 = 0xa7

	pppLCP  uint16 = 0xc021
	pppPAP  uint16 = 0xc023
	pppCHAP uint16 = 0xc223
	pppIPCP uint16 = 0x8021
	pppIPv4 uint16 = 0x0021
)

var broadcastMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

func init() {
	proto.RegisterDialer("pppoe", func(cfg *config.Config, stbMAC net.HardwareAddr) (proto.Dialer, error) {
		return New(cfg, stbMAC), nil
	})
}

type state int

const (
	stInit state = iota
	stPADISent
	stPADRSent
	stLCP
	stAuth
	stIPCP
	stOpen
)

func (s state) String() string {
	switch s {
	case stInit:
		return "init"
	case stPADISent:
		return "discovering"
	case stPADRSent:
		return "requesting"
	case stLCP:
		return "lcp"
	case stAuth:
		return "authenticating"
	case stIPCP:
		return "ipcp"
	case stOpen:
		return "open"
	default:
		return "unknown"
	}
}

// Dialer implements a user-space PPPoE client resilient to out-of-order LCP/PADS frames.
type Dialer struct {
	mu           sync.Mutex
	cfg          config.PPPoEConfig
	stbMAC       net.HardwareAddr
	send         proto.FrameSender
	cb           proto.Callbacks
	st           state
	brasMAC      net.HardwareAddr
	activeSID    uint16
	lastKilled   uint16
	myIP         net.IP
	lcpRxOK      bool
	lcpTxOK      bool
	authProto    uint16
	ipcpID       uint8
	echoSeq      uint8
	missedEchoes int
	lcpMagic     uint32
	hostUniq     [4]byte
	earlyLCP     []byte
	lastAction   time.Time
	stateTS      time.Time
	lastEcho     time.Time
	connectedAt  *time.Time
	reconnects   uint64
	lastErr      string
	cancel       context.CancelFunc
}

func New(cfg *config.Config, stbMAC net.HardwareAddr) *Dialer {
	return &Dialer{
		cfg:       cfg.Auth.PPPoE,
		stbMAC:    append(net.HardwareAddr(nil), stbMAC...),
		authProto: pppPAP,
		ipcpID:    1,
		echoSeq:   1,
	}
}

func (d *Dialer) Name() string { return "pppoe" }

func (d *Dialer) Start(ctx context.Context, send proto.FrameSender, cb proto.Callbacks) error {
	d.mu.Lock()
	d.send = send
	d.cb = cb
	d.st = stInit
	runCtx, cancel := context.WithCancel(ctx)
	d.cancel = cancel
	d.mu.Unlock()

	d.tick(time.Now())
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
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

func (d *Dialer) refreshTokens() {
	var b [8]byte
	_, _ = rand.Read(b[:])
	d.lcpMagic = binary.BigEndian.Uint32(b[0:4])
	if d.lcpMagic == 0 {
		d.lcpMagic = 0x14117cc5
	}
	copy(d.hostUniq[:], b[4:8])
}

func (d *Dialer) logf(level, format string, args ...any) {
	if d.cb.OnLog != nil {
		d.cb.OnLog(level, fmt.Sprintf(format, args...))
	}
}

func (d *Dialer) sendDisc(dst net.HardwareAddr, code uint8, sid uint16, tags []byte) {
	if d.send == nil {
		return
	}
	pkt := make([]byte, 6+len(tags))
	pkt[0] = 0x11
	pkt[1] = code
	binary.BigEndian.PutUint16(pkt[2:4], sid)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(tags)))
	copy(pkt[6:], tags)
	_ = d.send(vlan.EtherTypePPPoED, dst, pkt)
}

func (d *Dialer) sendPPP(protoID uint16, payload []byte) error {
	if d.send == nil || d.activeSID == 0 || len(d.brasMAC) != 6 {
		return nil
	}
	pkt := make([]byte, 8+len(payload))
	pkt[0] = 0x11
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], d.activeSID)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)+2))
	binary.BigEndian.PutUint16(pkt[6:8], protoID)
	copy(pkt[8:], payload)
	return d.send(vlan.EtherTypePPPoES, d.brasMAC, pkt)
}

func (d *Dialer) SendIPv4(ipPacket []byte) error {
	d.mu.Lock()
	if d.st != stOpen || d.activeSID == 0 {
		d.mu.Unlock()
		return nil
	}
	send := d.send
	sid := d.activeSID
	bras := d.brasMAC
	d.mu.Unlock()

	if send == nil || len(ipPacket) < 20 || len(ipPacket) > 1500 {
		return nil
	}
	pkt := make([]byte, 8+len(ipPacket))
	pkt[0] = 0x11
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], sid)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(ipPacket)+2))
	binary.BigEndian.PutUint16(pkt[6:8], pppIPv4)
	copy(pkt[8:], ipPacket)
	return send(vlan.EtherTypePPPoES, bras, pkt)
}

func (d *Dialer) sendPADI(now time.Time) {
	d.refreshTokens()
	svc := []byte(d.cfg.ServiceName)
	tags := make([]byte, 0, 4+len(svc)+8)
	tags = append(tags, 0x01, 0x01, byte(len(svc)>>8), byte(len(svc)))
	tags = append(tags, svc...)
	tags = append(tags, 0x01, 0x03, 0x00, 0x04)
	tags = append(tags, d.hostUniq[:]...)
	d.sendDisc(broadcastMAC, codePADI, 0, tags)
	d.st = stPADISent
	d.lastAction = now
	d.stateTS = now
	d.logf("info", "PPPoE PADI broadcast sent")
}

func (d *Dialer) sendLCPReq(now time.Time) {
	req := make([]byte, 14)
	req[0], req[1] = 0x01, 0x01
	binary.BigEndian.PutUint16(req[2:4], 14)
	req[4], req[5], req[6], req[7] = 0x01, 0x04, 0x05, 0xd4 // MRU 1492
	req[8], req[9] = 0x05, 0x06
	binary.BigEndian.PutUint32(req[10:14], d.lcpMagic)
	_ = d.sendPPP(pppLCP, req)
	d.lastAction = now
}

func (d *Dialer) sendPAPReq(now time.Time) {
	u := []byte(d.cfg.Username)
	p := []byte(d.cfg.Password)
	total := 6 + len(u) + len(p)
	pkt := make([]byte, total)
	pkt[0], pkt[1] = 0x01, 0x01
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[4] = byte(len(u))
	copy(pkt[5:], u)
	pkt[5+len(u)] = byte(len(p))
	copy(pkt[6+len(u):], p)
	_ = d.sendPPP(pppPAP, pkt)
	d.lastAction = now
	d.logf("info", "PPPoE PAP auth request sent")
}

func (d *Dialer) sendIPCPReq(now time.Time, id uint8) {
	ip4 := net.IPv4zero.To4()
	if d.myIP != nil {
		ip4 = d.myIP.To4()
	}
	req := []byte{0x01, id, 0x00, 0x0a, 0x03, 0x06, ip4[0], ip4[1], ip4[2], ip4[3]}
	_ = d.sendPPP(pppIPCP, req)
	d.lastAction = now
}

func (d *Dialer) resetLocked(now time.Time, reason string) {
	wasOpen := d.st == stOpen
	if d.activeSID != 0 && len(d.brasMAC) == 6 {
		d.sendDisc(d.brasMAC, codePADT, d.activeSID, nil)
		d.activeSID = 0
	}
	d.myIP = nil
	d.earlyLCP = nil
	d.missedEchoes = 0
	d.connectedAt = nil
	d.lastErr = reason
	if wasOpen {
		d.reconnects++
	}
	d.st = stPADISent
	d.lastAction = now
	d.stateTS = now
	if wasOpen && d.cb.OnDown != nil {
		go d.cb.OnDown(reason)
	}
}

func (d *Dialer) tick(now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.st != stOpen && d.st != stInit && d.st != stPADISent && now.Sub(d.stateTS) >= 8*time.Second {
		d.logf("warn", "PPPoE handshake timeout in state %s, redialing", d.st)
		d.resetLocked(now, "handshake timeout")
		return
	}

	switch d.st {
	case stInit:
		d.sendPADI(now)
	case stPADISent:
		if now.Sub(d.lastAction) >= 3*time.Second {
			d.sendPADI(now)
		}
	case stLCP:
		if !d.lcpTxOK && now.Sub(d.lastAction) >= 2*time.Second {
			d.sendLCPReq(now)
		}
	case stAuth:
		if d.authProto == pppPAP && now.Sub(d.lastAction) >= 2*time.Second {
			d.sendPAPReq(now)
		}
	case stIPCP:
		if now.Sub(d.lastAction) >= 2*time.Second {
			d.sendIPCPReq(now, d.ipcpID)
		}
	case stOpen:
		if now.Sub(d.lastEcho) >= d.cfg.LCPEchoInterval {
			if d.missedEchoes >= d.cfg.LCPEchoMaxMissed {
				d.logf("warn", "LCP echo missed %d times, dead peer detected — redialing", d.missedEchoes)
				d.resetLocked(now, "lcp echo timeout")
				return
			}
			echo := make([]byte, 8)
			echo[0], echo[1] = 0x09, d.echoSeq
			d.echoSeq++
			binary.BigEndian.PutUint16(echo[2:4], 8)
			binary.BigEndian.PutUint32(echo[4:8], d.lcpMagic)
			_ = d.sendPPP(pppLCP, echo)
			d.missedEchoes++
			d.lastEcho = now
		}
	}
}

func (d *Dialer) handleLCPLocked(now time.Time, p []byte) {
	if len(p) < 4 {
		return
	}
	code := p[0]
	l := int(binary.BigEndian.Uint16(p[2:4]))
	if l > len(p) {
		l = len(p)
	}
	if l < 4 {
		return
	}
	switch code {
	case 1: // Configure-Request
		for idx := 4; idx+2 <= l; {
			otype, olen := p[idx], int(p[idx+1])
			if olen < 2 || idx+olen > l {
				break
			}
			if otype == 3 && olen >= 4 {
				d.authProto = binary.BigEndian.Uint16(p[idx+2 : idx+4])
			}
			idx += olen
		}
		ack := append([]byte(nil), p[:l]...)
		ack[0] = 2
		_ = d.sendPPP(pppLCP, ack)
		d.lcpRxOK = true
		d.logf("info", "LCP peer config acknowledged (auth=0x%04x)", d.authProto)
	case 2: // Configure-Ack
		d.lcpTxOK = true
		d.logf("info", "LCP local config acknowledged")
	case 5: // Terminate-Request
		ack := append([]byte(nil), p[:l]...)
		ack[0] = 6
		_ = d.sendPPP(pppLCP, ack)
		d.logf("warn", "received LCP terminate request, redialing in 3s")
		d.resetLocked(now, "lcp terminate")
		return
	case 9: // Echo-Request
		if l >= 8 {
			rep := append([]byte(nil), p[:l]...)
			rep[0] = 10
			binary.BigEndian.PutUint32(rep[4:8], d.lcpMagic)
			_ = d.sendPPP(pppLCP, rep)
		}
		return
	case 10: // Echo-Reply
		d.missedEchoes = 0
		return
	}

	if (d.st == stLCP || d.st == stAuth) && d.lcpRxOK && d.lcpTxOK {
		d.st = stAuth
		d.stateTS = now
		if d.authProto == pppPAP {
			d.sendPAPReq(now)
		}
	}
}

// HandleFrame processes incoming PPPoE Discovery (0x8863) and Session (0x8864) frames.
func (d *Dialer) HandleFrame(etherType uint16, src, dst net.HardwareAddr, payload []byte) {
	if !bytes.Equal(dst, d.stbMAC) || bytes.Equal(src, d.stbMAC) {
		return
	}
	now := time.Now()

	if etherType == vlan.EtherTypePPPoED && len(payload) >= 6 {
		code := payload[1]
		sid := binary.BigEndian.Uint16(payload[2:4])
		plen := int(binary.BigEndian.Uint16(payload[4:6]))
		if 6+plen > len(payload) {
			plen = len(payload) - 6
		}
		tagsData := payload[6 : 6+plen]

		d.mu.Lock()
		defer d.mu.Unlock()

		switch {
		case code == codePADO && d.st == stPADISent:
			var rtags []byte
			for idx := 0; idx+4 <= len(tagsData); {
				t := binary.BigEndian.Uint16(tagsData[idx : idx+2])
				l := int(binary.BigEndian.Uint16(tagsData[idx+2 : idx+4]))
				if idx+4+l > len(tagsData) {
					break
				}
				if t == 0x0103 && (l != 4 || !bytes.Equal(tagsData[idx+4:idx+4+l], d.hostUniq[:])) {
					return
				}
				if t == 0x0101 || t == 0x0103 || t == 0x0104 || t == 0x0110 {
					rtags = append(rtags, tagsData[idx:idx+4+l]...)
				}
				idx += 4 + l
			}
			d.brasMAC = append(net.HardwareAddr(nil), src...)
			d.sendDisc(d.brasMAC, codePADR, 0, rtags)
			d.st = stPADRSent
			d.stateTS = now
			d.lastAction = now
			d.earlyLCP = nil
			d.logf("info", "received PADO from %s, sent PADR", d.brasMAC)

		case code == codePADS && (d.st == stPADRSent || d.st == stLCP):
			d.activeSID = sid
			d.st = stLCP
			d.stateTS = now
			d.lcpRxOK, d.lcpTxOK = false, false
			d.logf("info", "received PADS (session 0x%04x), starting LCP", sid)
			d.sendLCPReq(now)
			if len(d.earlyLCP) > 0 {
				cached := d.earlyLCP
				d.earlyLCP = nil
				d.handleLCPLocked(now, cached)
			}

		case code == codePADT && sid == d.activeSID && d.activeSID != 0:
			d.logf("warn", "received PADT for session 0x%04x, redialing", sid)
			d.activeSID = 0
			d.resetLocked(now, "received PADT")
		}
		return
	}

	if etherType != vlan.EtherTypePPPoES || len(payload) < 8 {
		return
	}
	sid := binary.BigEndian.Uint16(payload[2:4])
	pproto := binary.BigEndian.Uint16(payload[6:8])
	plen := int(binary.BigEndian.Uint16(payload[4:6])) - 2
	if plen < 0 {
		return
	}
	if 8+plen > len(payload) {
		plen = len(payload) - 8
	}
	p := payload[8 : 8+plen]

	d.mu.Lock()
	// Buffer early LCP arriving before PADS (fixes 0.7ms BRAS reordering bug)
	if d.st == stPADRSent && pproto == pppLCP && len(p) > 0 && len(p) <= 512 {
		d.earlyLCP = append([]byte(nil), p...)
		d.logf("info", "buffered early LCP packet arriving before PADS (session 0x%04x)", sid)
		d.mu.Unlock()
		return
	}
	if sid != d.activeSID {
		if sid != 0 && sid != d.lastKilled {
			d.sendDisc(src, codePADT, sid, nil)
			d.lastKilled = sid
			d.logf("info", "cleared stale session 0x%04x with PADT", sid)
		}
		d.mu.Unlock()
		return
	}
	if d.st == stOpen {
		d.missedEchoes = 0
	}

	switch pproto {
	case pppLCP:
		d.handleLCPLocked(now, p)
		d.mu.Unlock()
	case pppPAP:
		if len(p) >= 4 {
			if p[0] == 2 {
				d.logf("info", "PAP authenticated, requesting IP via IPCP")
				d.st = stIPCP
				d.stateTS = now
				d.ipcpID = 1
				d.sendIPCPReq(now, d.ipcpID)
			} else if p[0] == 3 {
				d.logf("error", "PAP authentication rejected, retrying in 3s")
				d.resetLocked(now, "PAP auth rejected")
			}
		}
		d.mu.Unlock()
	case pppCHAP:
		if len(p) >= 5 && p[0] == 1 {
			cid, vlen := p[1], int(p[4])
			if 5+vlen <= len(p) {
				h := md5.New()
				_, _ = h.Write([]byte{cid})
				_, _ = h.Write([]byte(d.cfg.Password))
				_, _ = h.Write(p[5 : 5+vlen])
				sum := h.Sum(nil)
				user := []byte(d.cfg.Username)
				rtot := 5 + len(sum) + len(user)
				resp := make([]byte, rtot)
				resp[0], resp[1] = 2, cid
				binary.BigEndian.PutUint16(resp[2:4], uint16(rtot))
				resp[4] = byte(len(sum))
				copy(resp[5:], sum)
				copy(resp[5+len(sum):], user)
				_ = d.sendPPP(pppCHAP, resp)
			}
		} else if len(p) >= 4 && p[0] == 3 {
			d.logf("info", "CHAP authenticated, requesting IP via IPCP")
			d.st = stIPCP
			d.stateTS = now
			d.ipcpID = 1
			d.sendIPCPReq(now, d.ipcpID)
		} else if len(p) >= 4 && p[0] == 4 {
			d.logf("error", "CHAP authentication rejected, retrying in 3s")
			d.resetLocked(now, "CHAP auth rejected")
		}
		d.mu.Unlock()
	case pppIPCP:
		var upInfo *proto.SessionInfo
		if len(p) >= 4 {
			code, id := p[0], p[1]
			l := int(binary.BigEndian.Uint16(p[2:4]))
			if l > len(p) {
				l = len(p)
			}
			switch code {
			case 1:
				ack := append([]byte(nil), p[:l]...)
				ack[0] = 2
				_ = d.sendPPP(pppIPCP, ack)
			case 2, 3:
				for idx := 4; idx+2 <= l; {
					ot, ol := p[idx], int(p[idx+1])
					if ol < 2 || idx+ol > l {
						break
					}
					if ot == 3 && ol == 6 {
						d.myIP = net.IPv4(p[idx+2], p[idx+3], p[idx+4], p[idx+5]).To4()
					}
					idx += ol
				}
				if code == 3 {
					d.ipcpID = id + 1
					d.sendIPCPReq(now, d.ipcpID)
				} else if code == 2 && d.myIP != nil && d.myIP[0] != 0 && d.st != stOpen {
					d.st = stOpen
					d.missedEchoes = 0
					d.lastEcho = now
					d.lastErr = ""
					t := now
					d.connectedAt = &t
					d.logf("info", "PPPoE connected! IPTV IP: %s", d.myIP)
					info := proto.SessionInfo{
						IP:        append(net.IP(nil), d.myIP...),
						Mask:      net.CIDRMask(24, 32),
						PeerMAC:   append(net.HardwareAddr(nil), d.brasMAC...),
						SessionID: d.activeSID,
					}
					upInfo = &info
				}
			case 4:
				d.ipcpID = id + 1
				d.sendIPCPReq(now, d.ipcpID)
			}
		}
		cb := d.cb.OnUp
		d.mu.Unlock()
		if upInfo != nil && cb != nil {
			cb(*upInfo)
		}
	case pppIPv4:
		isOpen := d.st == stOpen
		onIP := d.cb.OnIPv4Receive
		d.mu.Unlock()
		if isOpen && onIP != nil && len(p) >= 20 {
			ipLen := int(binary.BigEndian.Uint16(p[2:4]))
			if ipLen >= 20 && ipLen <= len(p) {
				onIP(p[:ipLen])
			} else {
				onIP(p)
			}
		}
	default:
		d.mu.Unlock()
	}
}

func (d *Dialer) Reconnect() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logf("info", "manual reconnect requested")
	d.resetLocked(time.Now(), "manual reconnect")
}

func (d *Dialer) Status() proto.DialerStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := proto.DialerStatus{
		Mode:        "pppoe",
		State:       d.st.String(),
		ConnectedAt: d.connectedAt,
		Reconnects:  d.reconnects,
		LastError:   d.lastErr,
	}
	if d.myIP != nil {
		st.IP = d.myIP.String()
	}
	if len(d.brasMAC) == 6 {
		st.PeerMAC = d.brasMAC.String()
	}
	if d.activeSID != 0 {
		st.SessionID = fmt.Sprintf("0x%04x", d.activeSID)
	}
	return st
}

func (d *Dialer) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel != nil {
		d.cancel()
	}
	if d.activeSID != 0 && len(d.brasMAC) == 6 {
		d.sendDisc(d.brasMAC, codePADT, d.activeSID, nil)
		d.activeSID = 0
	}
	return nil
}
