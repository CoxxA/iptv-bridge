package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultAndValidation(t *testing.T) {
	cfg := Default()
	if cfg.IsConfigured() {
		t.Fatalf("default config should start unconfigured for wizard mode")
	}

	cfg.Interface.STBMAC = "aa:bb:cc:dd:ee:01"
	cfg.Interface.HostMAC = "auto"
	cfg.Auth.Mode = "pppoe"
	cfg.Auth.PPPoE.Username = "demo_user@iptv"
	cfg.Auth.PPPoE.Password = "demo_secret"

	if !cfg.IsConfigured() {
		t.Fatalf("expected configured=true")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	hostMAC, err := cfg.ResolveHostMAC()
	if err != nil {
		t.Fatalf("ResolveHostMAC failed: %v", err)
	}
	if hostMAC.String() != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("expected auto host MAC aa:bb:cc:dd:ee:02, got %s", hostMAC)
	}

	// HostMAC equal to STBMAC must be rejected
	cfg.Interface.HostMAC = cfg.Interface.STBMAC
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error when host_mac == stb_mac")
	}
}

func TestRedactedAndSanitized(t *testing.T) {
	cfg := Default()
	cfg.API.Secret = "super-token"
	cfg.Interface.STBMAC = "aa:bb:cc:dd:ee:01"
	cfg.Interface.HostMAC = "aa:bb:cc:dd:ee:02"
	cfg.Auth.PPPoE.Username = "13800138000@iptv"
	cfg.Auth.PPPoE.Password = "s3cr3tPass"
	cfg.Auth.IPoE.Option60Value = "hex:0001020304050607"

	san := cfg.SanitizedForAPI()
	if san.API.Secret != "***" || san.Auth.PPPoE.Password != "***" {
		t.Fatalf("SanitizedForAPI failed to mask secrets")
	}
	if san.Interface.STBMAC != cfg.Interface.STBMAC {
		t.Fatalf("SanitizedForAPI should preserve operational STBMAC for editing")
	}

	red := cfg.Redacted()
	if red.API.Secret != "***" || red.Auth.PPPoE.Password != "***" {
		t.Fatalf("Redacted failed to mask secrets")
	}
	if strings.Contains(red.Interface.STBMAC, "dd:ee") {
		t.Fatalf("Redacted did not mask STB MAC: %s", red.Interface.STBMAC)
	}
	if strings.Contains(red.Auth.PPPoE.Username, "13800138000") {
		t.Fatalf("Redacted did not mask username: %s", red.Auth.PPPoE.Username)
	}
}

func TestSaveAtomicAndLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")

	cfg := Default()
	cfg.Interface.STBMAC = "aa:bb:cc:dd:ee:01"
	cfg.Interface.VLANID = 45
	cfg.Auth.Mode = "ipoe"
	cfg.Auth.IPoE.Option60Value = "hex:deadbeef"

	if err := cfg.SaveAtomic(p); err != nil {
		t.Fatalf("SaveAtomic: %v", err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", fi.Mode().Perm())
	}

	loaded, exists, err := Load(p)
	if err != nil || !exists {
		t.Fatalf("Load failed: exists=%v err=%v", exists, err)
	}
	if loaded.Interface.VLANID != 45 || loaded.Auth.IPoE.Option60Value != "hex:deadbeef" {
		t.Fatalf("loaded config mismatch: %+v", loaded)
	}
}

func TestParseHexOrASCII(t *testing.T) {
	b, err := ParseHexOrASCII("hex:0a:0b 0c")
	if err != nil || len(b) != 3 || b[0] != 0x0a || b[2] != 0x0c {
		t.Fatalf("unexpected hex parse: %x %v", b, err)
	}
	b, err = ParseHexOrASCII("CTC-IPTV")
	if err != nil || string(b) != "CTC-IPTV" {
		t.Fatalf("unexpected ascii parse: %q %v", string(b), err)
	}
}
