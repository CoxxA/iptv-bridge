package ipoe

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/proto"
	"github.com/CoxxA/iptv-bridge/internal/proto/vlan"
)

func TestParseClasslessRoutesOption121And249(t *testing.T) {
	// 10.0.0.0/8 via 10.1.2.1  +  192.168.100.0/24 via 10.1.2.254
	raw := []byte{
		8, 10, 10, 1, 2, 1,
		24, 192, 168, 100, 10, 1, 2, 254,
	}
	routes := ParseClasslessRoutes(raw)
	if len(routes) != 2 {
		t.Fatalf("expected 2 routes, got %d", len(routes))
	}
	if routes[0].Destination.String() != "10.0.0.0/8" || !routes[0].Gateway.Equal(net.IPv4(10, 1, 2, 1)) {
		t.Fatalf("unexpected route[0]: %+v", routes[0])
	}
	if routes[1].Destination.String() != "192.168.100.0/24" || !routes[1].Gateway.Equal(net.IPv4(10, 1, 2, 254)) {
		t.Fatalf("unexpected route[1]: %+v", routes[1])
	}
}

func TestIPoEDHCPHandshakeAndOption60Replay(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.Mode = "ipoe"
	cfg.Auth.IPoE.Option60Encoder = "raw"
	cfg.Auth.IPoE.Option60Value = "hex:000102435443"
	cfg.Auth.IPoE.Hostname = "STB-TEST"
	cfg.Routing.AcceptDHCPRoutes = true

	stbMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	srvMAC := net.HardwareAddr{0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}

	d, err := New(cfg, stbMAC)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.Close()

	var mu sync.Mutex
	var lastSent []byte
	var upInfo *proto.SessionInfo

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sendFn := func(_ uint16, _ net.HardwareAddr, payload []byte) error {
		mu.Lock()
		lastSent = append([]byte(nil), payload...)
		mu.Unlock()
		return nil
	}
	cb := proto.Callbacks{
		OnUp: func(info proto.SessionInfo) { upInfo = &info },
	}

	if err := d.Start(ctx, sendFn, cb); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Verify Discover contains exact raw Option 60 & Hostname
	mu.Lock()
	disc, ok := ParseDHCP(lastSent[28:])
	mu.Unlock()
	if !ok || disc.MsgType != dhcpDiscover {
		t.Fatalf("expected DHCP DISCOVER")
	}
	if string(disc.Options[optVendorClassID]) != "\x00\x01\x02CTC" {
		t.Fatalf("unexpected Option 60 bytes: %x", disc.Options[optVendorClassID])
	}
	if string(disc.Options[optHostname]) != "STB-TEST" {
		t.Fatalf("unexpected Option 12 hostname: %q", string(disc.Options[optHostname]))
	}

	// Helper to craft DHCP Offer / Ack
	makeResp := func(msgType uint8, extraOpts []byte) []byte {
		b := make([]byte, 240)
		b[0], b[1], b[2] = 2, 1, 6
		binary.BigEndian.PutUint32(b[4:8], disc.XID)
		copy(b[16:20], net.IPv4(10, 88, 0, 50).To4())
		copy(b[28:34], stbMAC)
		binary.BigEndian.PutUint32(b[236:240], dhcpMagicCookie)
		b = append(b, optMsgType, 1, msgType)
		b = append(b, optServerID, 4, 10, 88, 0, 1)
		b = append(b, optSubnetMask, 4, 255, 255, 255, 0)
		b = append(b, optRouter, 4, 10, 88, 0, 1)
		b = append(b, optLeaseTime, 4, 0, 0, 0x0e, 0x10)
		b = append(b, extraOpts...)
		b = append(b, optEnd)
		return WrapUDPIPv4(net.IPv4(10, 88, 0, 1), net.IPv4bcast, 67, 68, b)
	}

	// Offer -> Request
	d.HandleFrame(vlan.EtherTypeIPv4, srvMAC, stbMAC, makeResp(dhcpOffer, nil))
	// Ack with Option 121 route 220.160.0.0/16 via 10.88.0.1
	opt121 := []byte{optClasslessRoute, 7, 16, 220, 160, 10, 88, 0, 1}
	d.HandleFrame(vlan.EtherTypeIPv4, srvMAC, stbMAC, makeResp(dhcpAck, opt121))

	if upInfo == nil || !upInfo.IP.Equal(net.IPv4(10, 88, 0, 50)) {
		t.Fatalf("expected IPoE up with 10.88.0.50, got %+v", upInfo)
	}
	if len(upInfo.ExtraRoutes) != 1 || upInfo.ExtraRoutes[0].Destination.String() != "220.160.0.0/16" {
		t.Fatalf("expected Option 121 static route, got %+v", upInfo.ExtraRoutes)
	}
}
