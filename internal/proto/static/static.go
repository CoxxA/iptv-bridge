package static

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/proto"
	"github.com/CoxxA/iptv-bridge/internal/proto/vlan"
)

func init() {
	proto.RegisterDialer("static", func(cfg *config.Config, stbMAC net.HardwareAddr) (proto.Dialer, error) {
		return New(cfg, stbMAC)
	})
}

// Dialer implements transparent static-IP / pre-dialed ONT IPTV bridging.
type Dialer struct {
	mu      sync.Mutex
	ip      net.IP
	mask    net.IPMask
	gateway net.IP
	gwMAC   net.HardwareAddr
	stbMAC  net.HardwareAddr
	send    proto.FrameSender
	cb      proto.Callbacks
	state   string
	upAt    *time.Time
}

func New(cfg *config.Config, stbMAC net.HardwareAddr) (*Dialer, error) {
	ip, ipNet, err := net.ParseCIDR(cfg.Auth.Static.CIDR)
	if err != nil {
		return nil, fmt.Errorf("static mode requires valid cidr: %w", err)
	}
	gw := net.ParseIP(cfg.Auth.Static.Gateway).To4()
	return &Dialer{
		ip:      ip.To4(),
		mask:    ipNet.Mask,
		gateway: gw,
		gwMAC:   net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		stbMAC:  append(net.HardwareAddr(nil), stbMAC...),
		state:   "init",
	}, nil
}

func (d *Dialer) Name() string { return "static" }

func (d *Dialer) Start(_ context.Context, send proto.FrameSender, cb proto.Callbacks) error {
	d.mu.Lock()
	d.send = send
	d.cb = cb
	now := time.Now()
	d.upAt = &now
	d.state = "open"
	info := proto.SessionInfo{
		IP:      d.ip,
		Mask:    d.mask,
		Gateway: d.gateway,
		PeerMAC: d.gwMAC,
	}
	d.mu.Unlock()

	if cb.OnLog != nil {
		cb.OnLog("info", fmt.Sprintf("static bridge online: %s (gw %v)", d.ip, d.gateway))
	}
	if cb.OnUp != nil {
		cb.OnUp(info)
	}
	return nil
}

func (d *Dialer) HandleFrame(etherType uint16, src, _ net.HardwareAddr, payload []byte) {
	if etherType == vlan.EtherTypeARP && len(payload) >= 28 && d.gateway != nil {
		// Learn gateway MAC from ARP replies
		if payload[7] == 2 && net.IP(payload[14:18]).Equal(d.gateway) {
			d.mu.Lock()
			d.gwMAC = append(net.HardwareAddr(nil), src...)
			d.mu.Unlock()
		}
		return
	}
	if etherType == vlan.EtherTypeIPv4 && len(payload) >= 20 {
		if d.cb.OnIPv4Receive != nil {
			d.cb.OnIPv4Receive(payload)
		}
	}
}

func (d *Dialer) SendIPv4(ipPacket []byte) error {
	if len(ipPacket) < 20 {
		return nil
	}
	d.mu.Lock()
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

func (d *Dialer) Reconnect() {}

func (d *Dialer) Status() proto.DialerStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := proto.DialerStatus{
		Mode:        "static",
		State:       d.state,
		IP:          d.ip.String(),
		ConnectedAt: d.upAt,
	}
	if d.gateway != nil {
		st.Gateway = d.gateway.String()
	}
	return st
}

func (d *Dialer) Close() error {
	d.mu.Lock()
	d.state = "closed"
	d.mu.Unlock()
	return nil
}
