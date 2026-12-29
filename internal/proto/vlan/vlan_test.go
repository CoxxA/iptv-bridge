package vlan

import (
	"bytes"
	"net"
	"testing"
)

func TestWrapUnwrapUntaggedAndTagged(t *testing.T) {
	dst := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	src := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}
	shortPayload := []byte{0xde, 0xad, 0xbe, 0xef}

	// Short frames are IEEE 802.3 padded to 60 bytes
	raw := Wrap(dst, src, 0, EtherTypePPPoED, shortPayload)
	if len(raw) != 60 {
		t.Fatalf("expected 60-byte IEEE 802.3 padded frame, got %d", len(raw))
	}
	fr, ok := Unwrap(raw)
	if !ok || fr.VLANID != 0 || fr.EtherType != EtherTypePPPoED || !bytes.Equal(fr.Payload[:len(shortPayload)], shortPayload) {
		t.Fatalf("untagged unwrap mismatch: %+v", fr)
	}

	// Full-length >60B 802.1Q Tagged frame (VLAN 85) preserves exact payload length
	longPayload := bytes.Repeat([]byte{0xab}, 80)
	tagged := Wrap(dst, src, 85, EtherTypeIPv4, longPayload)
	if len(tagged) != 18+len(longPayload) {
		t.Fatalf("expected %d bytes tagged, got %d", 18+len(longPayload), len(tagged))
	}
	fr2, ok := Unwrap(tagged)
	if !ok || fr2.VLANID != 85 || fr2.EtherType != EtherTypeIPv4 || !bytes.Equal(fr2.Payload, longPayload) {
		t.Fatalf("tagged unwrap mismatch: %+v", fr2)
	}
}
