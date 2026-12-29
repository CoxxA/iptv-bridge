package extract

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/proto/ipoe"
	"github.com/CoxxA/iptv-bridge/internal/proto/vlan"
)

func buildSyntheticPCAP(frames [][]byte) []byte {
	var buf bytes.Buffer
	// Standard little-endian libpcap header (Ethernet LINKTYPE=1)
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 65535)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)
	buf.Write(hdr)
	for _, fr := range frames {
		rh := make([]byte, 16)
		binary.LittleEndian.PutUint32(rh[8:12], uint32(len(fr)))
		binary.LittleEndian.PutUint32(rh[12:16], uint32(len(fr)))
		buf.Write(rh)
		buf.Write(fr)
	}
	return buf.Bytes()
}

func TestLiveSingleNICPPPoESpooferAndVLAN(t *testing.T) {
	myMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}
	stbMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	bcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	var replies [][]byte
	cloner := NewCloner(myMAC, func(raw []byte) error {
		replies = append(replies, raw)
		return nil
	}, nil)

	// 1. STB sends VLAN 45 PADI
	padi := []byte{0x11, 0x09, 0x00, 0x00, 0x00, 0x04, 0x01, 0x01, 0x00, 0x00}
	if cloner.ProcessFrame(vlan.Wrap(bcast, stbMAC, 45, vlan.EtherTypePPPoED, padi)) {
		t.Fatalf("should not finish on PADI")
	}
	if len(replies) != 1 {
		t.Fatalf("expected spoofed PADO reply")
	}

	// 2. STB sends PADR -> Cloner replies with PADS + LCP PAP Req
	padr := []byte{0x11, 0x19, 0x00, 0x00, 0x00, 0x04, 0x01, 0x01, 0x00, 0x00}
	cloner.ProcessFrame(vlan.Wrap(myMAC, stbMAC, 45, vlan.EtherTypePPPoED, padr))
	if len(replies) != 3 {
		t.Fatalf("expected PADS + LCP PAP req, got %d total replies", len(replies))
	}

	// 3. STB sends PAP Auth-Request ("test_user", "test_pass")
	user, pass := "test_user@iptv", "test_pass_99"
	pap := []byte{0x01, 0x01, 0x00, byte(6 + len(user) + len(pass)), byte(len(user))}
	pap = append(pap, user...)
	pap = append(pap, byte(len(pass)))
	pap = append(pap, pass...)
	sess := make([]byte, 8+len(pap))
	sess[0], sess[1] = 0x11, 0x00
	binary.BigEndian.PutUint16(sess[2:4], spoofSessionID)
	binary.BigEndian.PutUint16(sess[4:6], uint16(len(pap)+2))
	binary.BigEndian.PutUint16(sess[6:8], 0xc023)
	copy(sess[8:], pap)

	if !cloner.ProcessFrame(vlan.Wrap(myMAC, stbMAC, 45, vlan.EtherTypePPPoES, sess)) {
		t.Fatalf("expected cloner to finish on PAP")
	}
	res := cloner.Result()
	if res.Mode != "pppoe" || res.VLANID != 45 || res.Username != user || res.Password != pass || res.HostMAC != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("unexpected PPPoE extract result: %+v", res)
	}
}

func TestOfflinePCAPIPoEOption60AndOption121Routes(t *testing.T) {
	stbMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	srvMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	bcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	// Synthetic STB DHCP Discover carrying binary Option 60 + Option 12 + Option 55 + Option 125
	disc := make([]byte, 240)
	disc[0], disc[1], disc[2] = 1, 1, 6
	copy(disc[28:34], stbMAC)
	binary.BigEndian.PutUint32(disc[236:240], 0x63825363)
	disc = append(disc, 53, 1, 1)                                     // Discover
	disc = append(disc, 60, 6, 0x00, 0x01, 'I', 'P', 'T', 'V')        // Binary Option 60
	disc = append(disc, 12, 7, 'S', 'T', 'B', '-', '0', '0', '1')     // Hostname
	disc = append(disc, 55, 3, 1, 3, 121)                             // PRL
	disc = append(disc, 125, 4, 0xaa, 0xbb, 0xcc, 0xdd)               // Extra Option 125
	disc = append(disc, 255)
	f1 := vlan.Wrap(bcast, stbMAC, 85, vlan.EtherTypeIPv4, ipoe.WrapUDPIPv4(net.IPv4zero, net.IPv4bcast, 68, 67, disc))

	// Synthetic ISP DHCP ACK carrying Option 121 static route 10.64.0.0/16 via 10.1.1.1
	ack := make([]byte, 240)
	ack[0], ack[1], ack[2] = 2, 1, 6
	copy(ack[28:34], stbMAC)
	binary.BigEndian.PutUint32(ack[236:240], 0x63825363)
	ack = append(ack, 53, 1, 5)
	ack = append(ack, 121, 7, 16, 10, 64, 10, 1, 1, 1)
	ack = append(ack, 255)
	f2 := vlan.Wrap(stbMAC, srvMAC, 85, vlan.EtherTypeIPv4, ipoe.WrapUDPIPv4(net.IPv4(10, 1, 1, 1), net.IPv4bcast, 67, 68, ack))

	pcapBytes := buildSyntheticPCAP([][]byte{f1, f2})
	res, err := FromPCAP(bytes.NewReader(pcapBytes))
	if err != nil {
		t.Fatalf("FromPCAP: %v", err)
	}
	if res.Mode != "ipoe" || res.VLANID != 85 || res.Option60Raw != "hex:000149505456" {
		t.Fatalf("unexpected IPoE result: %+v", res)
	}
	if res.Hostname != "STB-001" || res.ExtraOptions[125] != "hex:aabbccdd" {
		t.Fatalf("missing hostname or extra option 125: %+v", res)
	}
	if len(res.DHCPRoutes) != 1 || res.DHCPRoutes[0] != "10.64.0.0/16" {
		t.Fatalf("missing Option 121 route: %+v", res.DHCPRoutes)
	}

	cfg := res.ToConfig(config.Default(), "eth0")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("ToConfig produced invalid config: %v", err)
	}
}
