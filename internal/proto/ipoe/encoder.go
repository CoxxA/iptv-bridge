package ipoe

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/CoxxA/iptv-bridge/internal/config"
)

// Option60Encoder produces raw DHCP Option 60 (Vendor Class Identifier) bytes.
// Community contributors can register province-specific dynamic algorithms via RegisterEncoder.
type Option60Encoder interface {
	Name() string
	Encode(ctx context.Context, cfg config.IPoEConfig, stbMAC net.HardwareAddr) ([]byte, error)
}

var (
	encMu    sync.RWMutex
	encoders = map[string]func() Option60Encoder{}
)

// RegisterEncoder registers a pluggable Option 60 encoder by name.
func RegisterEncoder(name string, factory func() Option60Encoder) {
	encMu.Lock()
	defer encMu.Unlock()
	encoders[strings.ToLower(strings.TrimSpace(name))] = factory
}

// GetEncoder returns a registered encoder or an error.
func GetEncoder(name string) (Option60Encoder, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		key = "raw"
	}
	encMu.RLock()
	f, ok := encoders[key]
	encMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown option60 encoder %q", name)
	}
	return f(), nil
}

// RegisteredEncoders returns all available Option 60 encoder names.
func RegisteredEncoders() []string {
	encMu.RLock()
	defer encMu.RUnlock()
	out := make([]string, 0, len(encoders))
	for k := range encoders {
		out = append(out, k)
	}
	return out
}

func init() {
	RegisterEncoder("raw", func() Option60Encoder { return rawEncoder{} })
	RegisterEncoder("exec", func() Option60Encoder { return execEncoder{} })
}

type rawEncoder struct{}

func (rawEncoder) Name() string { return "raw" }

func (rawEncoder) Encode(_ context.Context, cfg config.IPoEConfig, _ net.HardwareAddr) ([]byte, error) {
	if strings.TrimSpace(cfg.Option60Value) == "" {
		return nil, nil
	}
	return config.ParseHexOrASCII(cfg.Option60Value)
}

// execEncoder invokes an external command to generate dynamic Option 60 bytes (stdout: ASCII or hex:...).
type execEncoder struct{}

func (execEncoder) Name() string { return "exec" }

func (execEncoder) Encode(ctx context.Context, cfg config.IPoEConfig, stbMAC net.HardwareAddr) ([]byte, error) {
	cmdline := strings.TrimSpace(cfg.Option60Exec)
	if cmdline == "" {
		return nil, fmt.Errorf("option60_encoder=exec requires auth.ipoe.option60_exec")
	}
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "/bin/sh", "-c", cmdline)
	cmd.Env = append(cmd.Environ(),
		"IPTV_STB_MAC="+stbMAC.String(),
		"IPTV_HOSTNAME="+cfg.Hostname,
	)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("option60 exec failed: %w", err)
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return nil, fmt.Errorf("option60 exec returned empty output")
	}
	return config.ParseHexOrASCII(trimmed)
}
