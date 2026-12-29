package igmp

import (
	"encoding/binary"
	"net"
	"sort"
	"sync"
	"time"
)

const (
	TypeQuery  uint8 = 0x11
	TypeReport uint8 = 0x16
	TypeLeave  uint8 = 0x17
)

// Checksum computes standard RFC 1071 ones-complement checksum.
func Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

// IsIPTVMulticast reports whether ip is a routable IPTV multicast group (excluding 224.0.0.0/24 and SSDP).
func IsIPTVMulticast(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil || ip4[0] < 224 || ip4[0] > 239 {
		return false
	}
	if ip4[0] == 224 && ip4[1] == 0 && ip4[2] == 0 {
		return false
	}
	if ip4[0] == 239 && ip4[1] == 255 && ip4[2] == 255 && ip4[3] == 250 {
		return false
	}
	return true
}

// BuildPacket builds a complete 32-byte IPv4+RouterAlert+IGMPv2 frame payload.
func BuildPacket(igmpType uint8, srcIP, groupIP net.IP) []byte {
	src4 := srcIP.To4()
	grp4 := groupIP.To4()
	if src4 == nil || grp4 == nil {
		return nil
	}
	pkt := make([]byte, 32)
	pkt[0] = 0x46 // IPv4, IHL=6 (24 bytes with Router Alert)
	pkt[1] = 0xc0 // DSCP CS6
	binary.BigEndian.PutUint16(pkt[2:4], 32)
	binary.BigEndian.PutUint16(pkt[4:6], 0x1357)
	pkt[8] = 1 // TTL
	pkt[9] = 2 // IPPROTO_IGMP
	copy(pkt[12:16], src4)
	if igmpType == TypeReport {
		copy(pkt[16:20], grp4)
	} else {
		// Leave goes to All-Routers 224.0.0.2
		pkt[16], pkt[17], pkt[18], pkt[19] = 224, 0, 0, 2
	}
	// IP Router Alert option (RFC 2113)
	pkt[20], pkt[21], pkt[22], pkt[23] = 0x94, 0x04, 0x00, 0x00
	binary.BigEndian.PutUint16(pkt[10:12], Checksum(pkt[0:24]))

	pkt[24] = igmpType
	pkt[25] = 0x00
	copy(pkt[28:32], grp4)
	binary.BigEndian.PutUint16(pkt[26:28], Checksum(pkt[24:32]))
	return pkt
}

// ParseQuery inspects an IPv4 packet and returns (queriedGroup, true) when it is an IGMPv2 Query (0x11).
func ParseQuery(ipPacket []byte) (net.IP, bool) {
	if len(ipPacket) < 28 || ipPacket[0]>>4 != 4 || ipPacket[9] != 2 {
		return nil, false
	}
	ihl := int(ipPacket[0]&0x0f) * 4
	if ihl < 20 || len(ipPacket) < ihl+8 {
		return nil, false
	}
	if ipPacket[ihl] != TypeQuery {
		return nil, false
	}
	grp := make(net.IP, 4)
	copy(grp, ipPacket[ihl+4:ihl+8])
	return grp, true
}

// GroupState tracks one active multicast group.
type GroupState struct {
	Group      net.IP
	NextReport time.Time
	JoinedAt   time.Time
}

// Tracker synchronizes virtual-NIC multicast memberships and replies to ISP IGMPv2 Queries.
type Tracker struct {
	mu       sync.Mutex
	groups   map[string]*GroupState
	interval time.Duration
}

func NewTracker(reportInterval time.Duration) *Tracker {
	if reportInterval <= 0 {
		reportInterval = 25 * time.Second
	}
	return &Tracker{
		groups:   make(map[string]*GroupState),
		interval: reportInterval,
	}
}

// Sync reconciles current OS multicast groups and emits Join/Refresh/Leave IGMPv2 packets.
func (t *Tracker) Sync(now time.Time, srcIP net.IP, current []net.IP, emit func(igmpType uint8, grp net.IP, pkt []byte)) {
	t.mu.Lock()
	defer t.mu.Unlock()

	seen := make(map[string]struct{}, len(current))
	for _, ip := range current {
		if !IsIPTVMulticast(ip) {
			continue
		}
		key := ip.To4().String()
		seen[key] = struct{}{}
		if gs, ok := t.groups[key]; ok {
			if !now.Before(gs.NextReport) {
				if pkt := BuildPacket(TypeReport, srcIP, gs.Group); pkt != nil {
					emit(TypeReport, gs.Group, pkt)
				}
				gs.NextReport = now.Add(t.interval)
			}
		} else {
			grp := append(net.IP(nil), ip.To4()...)
			t.groups[key] = &GroupState{
				Group:      grp,
				NextReport: now.Add(1500 * time.Millisecond),
				JoinedAt:   now,
			}
			if pkt := BuildPacket(TypeReport, srcIP, grp); pkt != nil {
				emit(TypeReport, grp, pkt)
			}
		}
	}

	for key, gs := range t.groups {
		if _, ok := seen[key]; !ok {
			if pkt := BuildPacket(TypeLeave, srcIP, gs.Group); pkt != nil {
				emit(TypeLeave, gs.Group, pkt)
			}
			delete(t.groups, key)
		}
	}
}

// HandleQuery replies immediately to General (0.0.0.0) or Group-Specific IGMPv2 Queries.
func (t *Tracker) HandleQuery(now time.Time, srcIP, queriedGroup net.IP, emit func(igmpType uint8, grp net.IP, pkt []byte)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	isGeneral := queriedGroup == nil || queriedGroup.Equal(net.IPv4zero)
	for _, gs := range t.groups {
		if isGeneral || gs.Group.Equal(queriedGroup) {
			if pkt := BuildPacket(TypeReport, srcIP, gs.Group); pkt != nil {
				emit(TypeReport, gs.Group, pkt)
			}
			gs.NextReport = now.Add(t.interval)
		}
	}
}

// LeaveAll emits Leave packets for every active group and clears state (used on shutdown/redial).
func (t *Tracker) LeaveAll(srcIP net.IP, emit func(igmpType uint8, grp net.IP, pkt []byte)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, gs := range t.groups {
		if pkt := BuildPacket(TypeLeave, srcIP, gs.Group); pkt != nil {
			emit(TypeLeave, gs.Group, pkt)
		}
		delete(t.groups, key)
	}
}

// ActiveGroups returns sorted string list of subscribed multicast groups.
func (t *Tracker) ActiveGroups() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]string, 0, len(t.groups))
	for k := range t.groups {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
