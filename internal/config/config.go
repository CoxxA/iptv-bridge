package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the single unified configuration for iptv-bridge.
type Config struct {
	API       APIConfig       `yaml:"api" json:"api"`
	UI        UIConfig        `yaml:"ui" json:"ui"`
	Interface InterfaceConfig `yaml:"interface" json:"interface"`
	Auth      AuthConfig      `yaml:"auth" json:"auth"`
	Routing   RoutingConfig   `yaml:"routing" json:"routing"`
	Hooks     HooksConfig     `yaml:"hooks" json:"hooks"`
	Log       LogConfig       `yaml:"log" json:"log"`
}

type APIConfig struct {
	Listen          string `yaml:"listen" json:"listen"`
	Secret          string `yaml:"secret" json:"secret"`
	LANOnly         bool   `yaml:"lan_only" json:"lan_only"`
	CORSAllowOrigin string `yaml:"cors_allow_origin" json:"cors_allow_origin"`
}

type UIConfig struct {
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	ExternalDir string `yaml:"external_dir" json:"external_dir"`
}

type InterfaceConfig struct {
	Physical string `yaml:"physical" json:"physical"`
	Virtual  string `yaml:"virtual" json:"virtual"`
	STBMAC   string `yaml:"stb_mac" json:"stb_mac"`
	HostMAC  string `yaml:"host_mac" json:"host_mac"`
	VLANID   uint16 `yaml:"vlan_id" json:"vlan_id"`
}

type AuthConfig struct {
	Mode   string       `yaml:"mode" json:"mode"` // pppoe | ipoe | static
	PPPoE  PPPoEConfig  `yaml:"pppoe" json:"pppoe"`
	IPoE   IPoEConfig   `yaml:"ipoe" json:"ipoe"`
	Static StaticConfig `yaml:"static" json:"static"`
}

type PPPoEConfig struct {
	Username         string        `yaml:"username" json:"username"`
	Password         string        `yaml:"password" json:"password"`
	ServiceName      string        `yaml:"service_name,omitempty" json:"service_name,omitempty"`
	LCPEchoInterval  time.Duration `yaml:"lcp_echo_interval" json:"lcp_echo_interval"`
	LCPEchoMaxMissed int           `yaml:"lcp_echo_max_missed" json:"lcp_echo_max_missed"`
}

type IPoEConfig struct {
	Option60Encoder string            `yaml:"option60_encoder" json:"option60_encoder"` // raw | exec | custom registered name
	Option60Value   string            `yaml:"option60_value" json:"option60_value"`     // ASCII or hex:...
	Option60Exec    string            `yaml:"option60_exec,omitempty" json:"option60_exec,omitempty"`
	Hostname        string            `yaml:"hostname,omitempty" json:"hostname,omitempty"`
	ClientID        string            `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	ParamReqList    string            `yaml:"param_req_list,omitempty" json:"param_req_list,omitempty"`
	ExtraOptions    map[uint8]string  `yaml:"extra_options,omitempty" json:"extra_options,omitempty"`
	EncoderParams   map[string]string `yaml:"encoder_params,omitempty" json:"encoder_params,omitempty"`
}

type StaticConfig struct {
	CIDR    string `yaml:"cidr" json:"cidr"`
	Gateway string `yaml:"gateway" json:"gateway"`
}

type RoutingConfig struct {
	TableID          int      `yaml:"table_id" json:"table_id"`
	MTU              int      `yaml:"mtu" json:"mtu"`
	MulticastRoutes  []string `yaml:"multicast_routes" json:"multicast_routes"`
	UnicastRoutes    []string `yaml:"unicast_routes" json:"unicast_routes"`
	AcceptDHCPRoutes bool     `yaml:"accept_dhcp_routes" json:"accept_dhcp_routes"`
}

type HooksConfig struct {
	OnUp   []string `yaml:"on_up,omitempty" json:"on_up,omitempty"`
	OnDown []string `yaml:"on_down,omitempty" json:"on_down,omitempty"`
}

type LogConfig struct {
	Level string `yaml:"level" json:"level"` // debug | info | warn | error
}

// Default returns a safe, wizard-ready default configuration.
func Default() *Config {
	phys := "eth0"
	virt := "iptv0"
	if runtime.GOOS == "darwin" {
		phys = "en0"
		virt = "feth0"
	}
	return &Config{
		API: APIConfig{
			Listen:          "127.0.0.1:5141",
			LANOnly:         true,
			CORSAllowOrigin: "*",
		},
		UI: UIConfig{
			Enabled: true,
		},
		Interface: InterfaceConfig{
			Physical: phys,
			Virtual:  virt,
			HostMAC:  "auto",
			VLANID:   0,
		},
		Auth: AuthConfig{
			Mode: "pppoe",
			PPPoE: PPPoEConfig{
				LCPEchoInterval:  20 * time.Second,
				LCPEchoMaxMissed: 3,
			},
			IPoE: IPoEConfig{
				Option60Encoder: "raw",
			},
		},
		Routing: RoutingConfig{
			TableID:          100,
			MTU:              1400,
			MulticastRoutes:  []string{"239.0.0.0/8"},
			AcceptDHCPRoutes: true,
		},
		Log: LogConfig{
			Level: "info",
		},
	}
}

// Load reads YAML config from disk; if missing, returns Default() and exists=false.
func Load(path string) (*Config, bool, error) {
	cfg := Default()
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, false, nil
		}
		return nil, false, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, true, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.ApplyDefaults()
	return cfg, true, nil
}

// ApplyDefaults fills missing zero-values with sensible defaults.
func (c *Config) ApplyDefaults() {
	def := Default()
	if c.API.Listen == "" {
		c.API.Listen = def.API.Listen
	}
	if c.Interface.Physical == "" {
		c.Interface.Physical = def.Interface.Physical
	}
	if c.Interface.Virtual == "" {
		c.Interface.Virtual = def.Interface.Virtual
	}
	if c.Interface.HostMAC == "" {
		c.Interface.HostMAC = "auto"
	}
	if c.Auth.Mode == "" {
		c.Auth.Mode = "pppoe"
	}
	c.Auth.Mode = strings.ToLower(strings.TrimSpace(c.Auth.Mode))
	if c.Auth.PPPoE.LCPEchoInterval <= 0 {
		c.Auth.PPPoE.LCPEchoInterval = 20 * time.Second
	}
	if c.Auth.PPPoE.LCPEchoMaxMissed <= 0 {
		c.Auth.PPPoE.LCPEchoMaxMissed = 3
	}
	if c.Auth.IPoE.Option60Encoder == "" {
		c.Auth.IPoE.Option60Encoder = "raw"
	}
	if c.Routing.TableID <= 0 {
		c.Routing.TableID = 100
	}
	if c.Routing.MTU <= 0 {
		c.Routing.MTU = 1400
	}
	if len(c.Routing.MulticastRoutes) == 0 {
		c.Routing.MulticastRoutes = []string{"239.0.0.0/8"}
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
}

// IsConfigured reports whether minimum credentials/network identity are present to start dialing.
func (c *Config) IsConfigured() bool {
	if strings.TrimSpace(c.Interface.Physical) == "" || strings.TrimSpace(c.Interface.STBMAC) == "" {
		return false
	}
	switch c.Auth.Mode {
	case "pppoe":
		return c.Auth.PPPoE.Username != "" && c.Auth.PPPoE.Password != "" &&
			!strings.Contains(c.Auth.PPPoE.Username, "your_account") &&
			!strings.Contains(c.Auth.PPPoE.Password, "your_password")
	case "ipoe":
		return true
	case "static":
		return c.Auth.Static.CIDR != ""
	default:
		return false
	}
}

// ResolveHostMAC returns the concrete MAC for the physical NIC (offsetting the last byte when "auto").
func (c *Config) ResolveHostMAC() (net.HardwareAddr, error) {
	stb, err := net.ParseMAC(c.Interface.STBMAC)
	if err != nil {
		return nil, fmt.Errorf("invalid stb_mac %q: %w", c.Interface.STBMAC, err)
	}
	if strings.EqualFold(c.Interface.HostMAC, "auto") || strings.TrimSpace(c.Interface.HostMAC) == "" {
		host := append(net.HardwareAddr(nil), stb...)
		host[len(host)-1] = byte((int(host[len(host)-1]) + 1) & 0xff)
		return host, nil
	}
	host, err := net.ParseMAC(c.Interface.HostMAC)
	if err != nil {
		return nil, fmt.Errorf("invalid host_mac %q: %w", c.Interface.HostMAC, err)
	}
	return host, nil
}

// Validate checks configuration correctness for runtime execution.
func (c *Config) Validate() error {
	c.ApplyDefaults()
	if strings.TrimSpace(c.Interface.Physical) == "" {
		return errors.New("interface.physical is required")
	}
	if strings.TrimSpace(c.Interface.Virtual) == "" {
		return errors.New("interface.virtual is required")
	}
	if c.Interface.VLANID > 4094 {
		return fmt.Errorf("interface.vlan_id must be 0..4094, got %d", c.Interface.VLANID)
	}
	if c.Routing.MTU < 576 || c.Routing.MTU > 1492 {
		return fmt.Errorf("routing.mtu must be 576..1492, got %d", c.Routing.MTU)
	}
	stb, err := net.ParseMAC(c.Interface.STBMAC)
	if err != nil || len(stb) != 6 {
		return fmt.Errorf("invalid interface.stb_mac %q", c.Interface.STBMAC)
	}
	host, err := c.ResolveHostMAC()
	if err != nil || len(host) != 6 {
		return fmt.Errorf("invalid interface.host_mac %q", c.Interface.HostMAC)
	}
	if strings.EqualFold(stb.String(), host.String()) {
		return errors.New("interface.host_mac must differ from interface.stb_mac to avoid OS kernel PPPoE/DHCP interference")
	}
	switch c.Auth.Mode {
	case "pppoe":
		if strings.TrimSpace(c.Auth.PPPoE.Username) == "" || strings.TrimSpace(c.Auth.PPPoE.Password) == "" {
			return errors.New("auth.pppoe.username and password are required in pppoe mode")
		}
	case "ipoe":
		if c.Auth.IPoE.Option60Value != "" {
			if _, err := ParseHexOrASCII(c.Auth.IPoE.Option60Value); err != nil {
				return fmt.Errorf("invalid auth.ipoe.option60_value: %w", err)
			}
		}
		if c.Auth.IPoE.ParamReqList != "" {
			if _, err := ParseHexOrASCII("hex:" + strings.TrimPrefix(c.Auth.IPoE.ParamReqList, "hex:")); err != nil {
				return fmt.Errorf("invalid auth.ipoe.param_req_list: %w", err)
			}
		}
	case "static":
		if _, _, err := net.ParseCIDR(c.Auth.Static.CIDR); err != nil {
			return fmt.Errorf("invalid auth.static.cidr %q: %w", c.Auth.Static.CIDR, err)
		}
		if c.Auth.Static.Gateway != "" && net.ParseIP(c.Auth.Static.Gateway) == nil {
			return fmt.Errorf("invalid auth.static.gateway %q", c.Auth.Static.Gateway)
		}
	default:
		return fmt.Errorf("unsupported auth.mode %q (expected pppoe, ipoe, or static)", c.Auth.Mode)
	}
	for _, cidr := range append(append([]string(nil), c.Routing.MulticastRoutes...), c.Routing.UnicastRoutes...) {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("invalid route CIDR %q: %w", cidr, err)
		}
	}
	return nil
}

// SanitizedForAPI masks authentication secrets for authenticated API/Web UI config reads,
// keeping operational fields (MACs, username, routes) editable in the Web Console.
func (c *Config) SanitizedForAPI() *Config {
	cp := *c
	if cp.API.Secret != "" {
		cp.API.Secret = "***"
	}
	if cp.Auth.PPPoE.Password != "" {
		cp.Auth.PPPoE.Password = "***"
	}
	return &cp
}

// Redacted returns a deep copy with all sensitive fields masked for public bug reports / doctor --redact.
func (c *Config) Redacted() *Config {
	cp := *c
	if cp.API.Secret != "" {
		cp.API.Secret = "***"
	}
	if cp.Auth.PPPoE.Password != "" {
		cp.Auth.PPPoE.Password = "***"
	}
	if cp.Auth.PPPoE.Username != "" {
		cp.Auth.PPPoE.Username = MaskString(cp.Auth.PPPoE.Username)
	}
	if cp.Auth.IPoE.Option60Value != "" {
		cp.Auth.IPoE.Option60Value = MaskString(cp.Auth.IPoE.Option60Value)
	}
	if len(c.Interface.STBMAC) == 17 {
		cp.Interface.STBMAC = c.Interface.STBMAC[:8] + ":**:**:" + c.Interface.STBMAC[15:]
	}
	if len(c.Interface.HostMAC) == 17 {
		cp.Interface.HostMAC = c.Interface.HostMAC[:8] + ":**:**:" + c.Interface.HostMAC[15:]
	}
	return &cp
}

// MaskString hides middle characters of sensitive tokens.
func MaskString(s string) string {
	if len(s) <= 4 {
		return "***"
	}
	if len(s) <= 8 {
		return s[:2] + "***" + s[len(s)-1:]
	}
	return s[:3] + "***" + s[len(s)-3:]
}

// SaveAtomic writes YAML configuration atomically with 0600 permissions.
func (c *Config) SaveAtomic(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".config-*.yaml")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// ParseHexOrASCII parses either "hex:001122" or plain ASCII text into raw bytes.
func ParseHexOrASCII(val string) ([]byte, error) {
	if strings.HasPrefix(strings.ToLower(val), "hex:") {
		cleaned := strings.ReplaceAll(strings.TrimSpace(val[4:]), ":", "")
		cleaned = strings.ReplaceAll(cleaned, " ", "")
		return hex.DecodeString(cleaned)
	}
	return []byte(val), nil
}
