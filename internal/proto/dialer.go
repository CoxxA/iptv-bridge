package proto

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/CoxxA/iptv-bridge/internal/config"
)

// StaticRoute represents an IPv4 route received via DHCP Option 121/249 or config.
type StaticRoute struct {
	Destination net.IPNet `json:"destination"`
	Gateway     net.IP    `json:"gateway"`
}

// SessionInfo holds the active L3 session parameters established by a Dialer.
type SessionInfo struct {
	IP          net.IP
	Mask        net.IPMask
	Gateway     net.IP
	PeerMAC     net.HardwareAddr
	DNS         []net.IP
	ExtraRoutes []StaticRoute
	SessionID   uint16
	LeaseTime   time.Duration
}

// DialerStatus is a thread-safe snapshot exposed to API/CLI/Web UI.
type DialerStatus struct {
	Mode          string        `json:"mode"`
	State         string        `json:"state"`
	IP            string        `json:"ip,omitempty"`
	Gateway       string        `json:"gateway,omitempty"`
	PeerMAC       string        `json:"peer_mac,omitempty"`
	SessionID     string        `json:"session_id,omitempty"`
	ConnectedAt   *time.Time    `json:"connected_at,omitempty"`
	Reconnects    uint64        `json:"reconnects"`
	LastError     string        `json:"last_error,omitempty"`
	LeaseDuration time.Duration `json:"lease_duration,omitempty"`
}

// FrameSender abstracts raw Ethernet frame injection onto the physical uplink.
type FrameSender func(etherType uint16, dst net.HardwareAddr, payload []byte) error

// Callbacks decouples Dialer protocol events from Engine/Platform orchestration.
type Callbacks struct {
	OnUp          func(info SessionInfo)
	OnDown        func(reason string)
	OnIPv4Receive func(ipPacket []byte)
	OnLog         func(level, msg string)
}

// Dialer is the pluggable access-authentication protocol contract (pppoe, ipoe, static, ...).
type Dialer interface {
	Name() string
	Start(ctx context.Context, send FrameSender, cb Callbacks) error
	HandleFrame(etherType uint16, src, dst net.HardwareAddr, payload []byte)
	SendIPv4(ipPacket []byte) error
	Reconnect()
	Status() DialerStatus
	Close() error
}

// DialerFactory constructs a Dialer from unified config.
type DialerFactory func(cfg *config.Config, stbMAC net.HardwareAddr) (Dialer, error)

var (
	dialerMu sync.RWMutex
	dialers  = map[string]DialerFactory{}
)

// RegisterDialer registers a named access protocol implementation.
func RegisterDialer(name string, factory DialerFactory) {
	dialerMu.Lock()
	defer dialerMu.Unlock()
	dialers[name] = factory
}

// NewDialer constructs the configured Dialer by name.
func NewDialer(cfg *config.Config, stbMAC net.HardwareAddr) (Dialer, error) {
	dialerMu.RLock()
	factory, ok := dialers[cfg.Auth.Mode]
	dialerMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown dialer mode %q", cfg.Auth.Mode)
	}
	return factory(cfg, stbMAC)
}

// RegisteredDialers lists all compiled-in dialer modes.
func RegisteredDialers() []string {
	dialerMu.RLock()
	defer dialerMu.RUnlock()
	names := make([]string, 0, len(dialers))
	for k := range dialers {
		names = append(names, k)
	}
	return names
}
