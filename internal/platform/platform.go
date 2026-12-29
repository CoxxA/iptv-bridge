package platform

import (
	"context"
	"net"

	"github.com/CoxxA/iptv-bridge/internal/config"
)

// FilterSpec describes kernel-level BPF capture filtering parameters.
type FilterSpec struct {
	Mode   string           // "extract" | "pppoe" | "ipoe" | "static" | "virtual"
	STBMAC net.HardwareAddr // MAC to filter on
	VLANID uint16           // 0 = untagged, >0 = 802.1Q VLAN
}

// PacketTransport abstracts raw L2 Ethernet frame I/O on a physical NIC.
type PacketTransport interface {
	ReadFrame(ctx context.Context) ([]byte, error)
	WriteFrame(raw []byte) error
	Close() error
}

// VirtualNIC abstracts the isolated IPTV virtual Ethernet interface (feth0 on macOS, iptv0 TAP on Linux).
type VirtualNIC interface {
	Name() string
	PeerMAC() net.HardwareAddr
	ReadIPv4(ctx context.Context) ([]byte, error)
	WriteIPv4(ipPacket []byte, peerMAC net.HardwareAddr) error
	Close() error
}

// RouteSpec describes isolated L3 addressing and routes applied after Dialer comes up.
type RouteSpec struct {
	IP              net.IP
	Mask            net.IPMask
	Gateway         net.IP
	PeerMAC         net.HardwareAddr
	MTU             int
	TableID         int
	MulticastRoutes []string
	UnicastRoutes   []string
}

// NICInfo describes a host network interface for UI/CLI discovery.
type NICInfo struct {
	Name  string   `json:"name"`
	MAC   string   `json:"mac"`
	Flags string   `json:"flags"`
	Up    bool     `json:"up"`
	Addrs []string `json:"addrs,omitempty"`
}

// DoctorItem represents a single structured self-check item.
type DoctorItem struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // pass | warn | fail | info
	Message string `json:"message"`
}

// Platform is the OS Hardware Abstraction Layer (implemented per OS via build tags).
type Platform interface {
	Name() string
	SupportsGateway() bool
	PreparePhysicalNIC(iface string, hostMAC net.HardwareAddr) error
	OpenTransport(iface string, filter FilterSpec) (PacketTransport, error)
	CreateVirtualNIC(name string, stbMAC net.HardwareAddr) (VirtualNIC, error)
	ConfigureNetwork(nic VirtualNIC, spec RouteSpec) ([]string, error)
	CleanupNetwork(nicName string, spec RouteSpec) error
	MulticastGroups(nicName string) ([]net.IP, error)
	DoctorChecks(cfg *config.Config, redact bool) []DoctorItem
}

// ListInterfaces returns non-loopback host interfaces with hardware addresses.
func ListInterfaces() ([]NICInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []NICInfo
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		var astr []string
		for _, a := range addrs {
			astr = append(astr, a.String())
		}
		out = append(out, NICInfo{
			Name:  ifc.Name,
			MAC:   ifc.HardwareAddr.String(),
			Flags: ifc.Flags.String(),
			Up:    ifc.Flags&net.FlagUp != 0,
			Addrs: astr,
		})
	}
	return out, nil
}
