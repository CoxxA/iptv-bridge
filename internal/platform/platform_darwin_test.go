//go:build darwin

package platform

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestDarwinBPFStructSizesAndFilters(t *testing.T) {
	if sz := unsafe.Sizeof(unix.BpfProgram{}); sz != 16 {
		t.Fatalf("expected sizeof(BpfProgram)==16 for BIOCSETF 0x80104267, got %d", sz)
	}
	if sz := unsafe.Sizeof(unix.Timeval{}); sz != 16 {
		t.Fatalf("expected sizeof(Timeval)==16 for BIOCSRTIMEOUT 0x8010426d, got %d", sz)
	}
	for _, spec := range []FilterSpec{
		{Mode: "virtual"},
		{Mode: "pppoe", VLANID: 0},
		{Mode: "pppoe", VLANID: 45},
		{Mode: "extract"},
		{Mode: "ipoe"},
	} {
		insns := buildDarwinBPF(spec)
		if len(insns) == 0 {
			t.Fatalf("empty BPF program for spec %+v", spec)
		}
	}
}

func TestDarwinSysctlMulticastGroupsUnprivileged(t *testing.T) {
	p := Current()
	groups, err := p.MulticastGroups("lo0")
	if err != nil {
		t.Fatalf("sysctl NET_RT_IFLIST2 on lo0 failed: %v", err)
	}
	// lo0 always has 224.0.0.1 joined on macOS
	foundAllHosts := false
	for _, g := range groups {
		if g.String() == "224.0.0.1" {
			foundAllHosts = true
			break
		}
	}
	if !foundAllHosts {
		t.Fatalf("expected 224.0.0.1 in lo0 multicast groups via sysctl NET_RT_IFLIST2, got %v", groups)
	}
}
