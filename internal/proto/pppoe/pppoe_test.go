package pppoe

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/proto"
	"github.com/CoxxA/iptv-bridge/internal/proto/vlan"
)

func TestPPPoEHandshakeWithEarlyLCPBuffering(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.Mode = "pppoe"
	cfg.Auth.PPPoE.Username = "demo@iptv"
	cfg.Auth.PPPoE.Password = "secret123"
	cfg.Auth.PPPoE.LCPEchoInterval = 10 * time.Second

	stbMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	brasMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}

	d := New(cfg, stbMAC)

	var mu sync.Mutex
	var sent []struct {
		et      uint16
		payload []byte
	}
	var upSession *proto.SessionInfo
	var rxIP []byte

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer d.Close()

	sendFn := func(etherType uint16, _ net.HardwareAddr, payload []byte) error {
		mu.Lock()
		sent = append(sent, struct {
			et      uint16
			payload []byte
		}{etherType, append([]byte(nil), payload...)})
		mu.Unlock()
		return nil
	}
	cb := proto.Callbacks{
		OnUp:          func(info proto.SessionInfo) { upSession = &info },
		OnIPv4Receive: func(ip []byte) { rxIP = append([]byte(nil), ip...) },
	}

	if err := d.Start(ctx, sendFn, cb); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Step 1: Verify PADI was emitted and grab Host-Uniq
	mu.Lock()
	if len(sent) == 0 || sent[0].et != vlan.EtherTypePPPoED || sent[0].payload[1] != codePADI {
		mu.Unlock()
		t.Fatalf("expected PADI")
	}
	padiTags := sent[0].payload[6:]
	mu.Unlock()

	// Step 2: Reply with PADO echoing tags
	pado := make([]byte, 6+len(padiTags))
	pado[0], pado[1] = 0x11, codePADO
	binary.BigEndian.PutUint16(pado[4:6], uint16(len(padiTags)))
	copy(pado[6:], padiTags)
	d.HandleFrame(vlan.EtherTypePPPoED, brasMAC, stbMAC, pado)

	// Step 3: Inject EARLY LCP Configure-Request (0.7ms BEFORE PADS!) to test anti-race buffering
	var sid uint16 = 0x2026
	lcpPeerReq := []byte{0x01, 0x01, 0x00, 0x08, 0x03, 0x04, 0xc0, 0x23} // Request PAP
	earlySess := make([]byte, 8+len(lcpPeerReq))
	earlySess[0], earlySess[1] = 0x11, 0x00
	binary.BigEndian.PutUint16(earlySess[2:4], sid)
	binary.BigEndian.PutUint16(earlySess[4:6], uint16(len(lcpPeerReq)+2))
	binary.BigEndian.PutUint16(earlySess[6:8], pppLCP)
	copy(earlySess[8:], lcpPeerReq)
	d.HandleFrame(vlan.EtherTypePPPoES, brasMAC, stbMAC, earlySess)

	// Step 4: Now send PADS — Dialer must replay buffered early LCP immediately!
	pads := []byte{0x11, codePADS, byte(sid >> 8), byte(sid), 0x00, 0x00}
	d.HandleFrame(vlan.EtherTypePPPoED, brasMAC, stbMAC, pads)

	// Step 5: Ack local LCP Req -> Dialer automatically transitions to Auth and sends PAP
	lcpAck := []byte{0x02, 0x01, 0x00, 0x04}
	ackSess := []byte{0x11, 0x00, byte(sid >> 8), byte(sid), 0x00, 0x06, 0xc0, 0x21}
	ackSess = append(ackSess, lcpAck...)
	d.HandleFrame(vlan.EtherTypePPPoES, brasMAC, stbMAC, ackSess)

	// Verify PAP request was sent
	foundPAP := false
	mu.Lock()
	for _, s := range sent {
		if s.et == vlan.EtherTypePPPoES && len(s.payload) >= 8 && binary.BigEndian.Uint16(s.payload[6:8]) == pppPAP {
			foundPAP = true
		}
	}
	mu.Unlock()
	if !foundPAP {
		t.Fatalf("expected PAP auth request after early-LCP replay + LCP Ack")
	}

	// Step 6: PAP Ack -> IPCP Nak (assign 10.20.30.40) -> IPCP Ack -> Session Up!
	papAck := []byte{0x11, 0x00, byte(sid >> 8), byte(sid), 0x00, 0x06, 0xc0, 0x23, 0x02, 0x01, 0x00, 0x04}
	d.HandleFrame(vlan.EtherTypePPPoES, brasMAC, stbMAC, papAck)

	ipcpNak := []byte{0x11, 0x00, byte(sid >> 8), byte(sid), 0x00, 0x0c, 0x80, 0x21,
		0x03, 0x01, 0x00, 0x0a, 0x03, 0x06, 10, 20, 30, 40}
	d.HandleFrame(vlan.EtherTypePPPoES, brasMAC, stbMAC, ipcpNak)

	ipcpAck := []byte{0x11, 0x00, byte(sid >> 8), byte(sid), 0x00, 0x0c, 0x80, 0x21,
		0x02, 0x02, 0x00, 0x0a, 0x03, 0x06, 10, 20, 30, 40}
	d.HandleFrame(vlan.EtherTypePPPoES, brasMAC, stbMAC, ipcpAck)

	if upSession == nil || !upSession.IP.Equal(net.IPv4(10, 20, 30, 40)) {
		t.Fatalf("expected Session Up with IP 10.20.30.40, got %+v", upSession)
	}
	if d.Status().State != "open" {
		t.Fatalf("expected state open, got %s", d.Status().State)
	}

	// Step 7: Receive IPv4 data packet through PPPoE session
	fakeIP := make([]byte, 24)
	fakeIP[0] = 0x45
	binary.BigEndian.PutUint16(fakeIP[2:4], 24)
	ipSess := append([]byte{0x11, 0x00, byte(sid >> 8), byte(sid), 0x00, 26, 0x00, 0x21}, fakeIP...)
	d.HandleFrame(vlan.EtherTypePPPoES, brasMAC, stbMAC, ipSess)
	if len(rxIP) != 24 {
		t.Fatalf("expected 24-byte IPv4 callback, got %d", len(rxIP))
	}
}
