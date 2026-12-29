package igmp

import (
	"net"
	"testing"
	"time"
)

func TestBuildAndVerifyChecksums(t *testing.T) {
	src := net.IPv4(10, 10, 10, 2)
	grp := net.IPv4(239, 77, 0, 1)

	rep := BuildPacket(TypeReport, src, grp)
	if len(rep) != 32 {
		t.Fatalf("expected 32-byte IGMPv2 packet, got %d", len(rep))
	}
	if Checksum(rep[0:24]) != 0 {
		t.Fatalf("invalid IPv4 header checksum")
	}
	if Checksum(rep[24:32]) != 0 {
		t.Fatalf("invalid IGMPv2 payload checksum")
	}
	if rep[20] != 0x94 || rep[21] != 0x04 {
		t.Fatalf("missing RFC 2113 Router Alert option")
	}

	leave := BuildPacket(TypeLeave, src, grp)
	if !net.IP(leave[16:20]).Equal(net.IPv4(224, 0, 0, 2)) {
		t.Fatalf("expected Leave destination 224.0.0.2, got %s", net.IP(leave[16:20]))
	}
}

func TestIsIPTVMulticast(t *testing.T) {
	if !IsIPTVMulticast(net.IPv4(239, 77, 0, 1)) {
		t.Fatalf("239.77.0.1 should be valid IPTV multicast")
	}
	if IsIPTVMulticast(net.IPv4(224, 0, 0, 251)) {
		t.Fatalf("mDNS 224.0.0.251 must be filtered out")
	}
	if IsIPTVMulticast(net.IPv4(239, 255, 255, 250)) {
		t.Fatalf("SSDP 239.255.255.250 must be filtered out")
	}
	if IsIPTVMulticast(net.IPv4(192, 168, 1, 1)) {
		t.Fatalf("unicast IP must return false")
	}
}

func TestTrackerSyncQueryAndLeave(t *testing.T) {
	tr := NewTracker(25 * time.Second)
	src := net.IPv4(10, 0, 0, 2)
	g1 := net.IPv4(239, 1, 1, 1)
	g2 := net.IPv4(239, 1, 1, 2)
	now := time.Now()

	var events []uint8
	emit := func(typ uint8, _ net.IP, _ []byte) { events = append(events, typ) }

	// Join g1 & g2
	tr.Sync(now, src, []net.IP{g1, g2, net.IPv4(224, 0, 0, 1)}, emit)
	if len(events) != 2 || events[0] != TypeReport || events[1] != TypeReport {
		t.Fatalf("expected 2 initial reports, got %v", events)
	}
	if len(tr.ActiveGroups()) != 2 {
		t.Fatalf("expected 2 active groups")
	}

	// ParseQuery + HandleQuery (General Query 0.0.0.0)
	events = nil
	qPkt := BuildPacket(TypeQuery, net.IPv4(10, 0, 0, 1), net.IPv4zero)
	qGrp, ok := ParseQuery(qPkt)
	if !ok || !qGrp.Equal(net.IPv4zero) {
		t.Fatalf("ParseQuery failed: ok=%v grp=%v", ok, qGrp)
	}
	tr.HandleQuery(now.Add(time.Second), src, qGrp, emit)
	if len(events) != 2 {
		t.Fatalf("expected 2 query replies, got %d", len(events))
	}

	// Leave g2
	events = nil
	tr.Sync(now.Add(2*time.Second), src, []net.IP{g1}, emit)
	if len(events) != 1 || events[0] != TypeLeave {
		t.Fatalf("expected 1 leave, got %v", events)
	}

	// LeaveAll
	events = nil
	tr.LeaveAll(src, emit)
	if len(events) != 1 || events[0] != TypeLeave || len(tr.ActiveGroups()) != 0 {
		t.Fatalf("LeaveAll failed")
	}
}
