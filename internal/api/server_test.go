package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/engine"
	"github.com/CoxxA/iptv-bridge/internal/platform"
)

func TestAPIAuthLANOnlyAndConfigDecoupling(t *testing.T) {
	cfg := config.Default()
	cfg.API.Secret = "my-secret-key"
	cfg.API.LANOnly = true
	cfg.Interface.STBMAC = "aa:bb:cc:dd:ee:01"
	cfg.Auth.Mode = "pppoe"
	cfg.Auth.PPPoE.Username = "demo@iptv"
	cfg.Auth.PPPoE.Password = "plain-pass"

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	eng := engine.New(cfg, cfgPath, platform.Current())
	defer eng.Shutdown()

	srv := NewServer(context.Background(), eng)
	h := srv.Handler()

	// 1. Missing Bearer token -> 401
	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}

	// 2. Public IP with lan_only=true -> 403
	req = httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	req.RemoteAddr = "8.8.8.8:12345"
	req.Header.Set("Authorization", "Bearer my-secret-key")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for public IP, got %d", rr.Code)
	}

	// 3. Valid Bearer token from LAN -> 200 & password masked in GET /api/v1/config
	req = httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	req.RemoteAddr = "192.168.1.50:54321"
	req.Header.Set("Authorization", "Bearer my-secret-key")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var gotCfg config.Config
	if err := json.Unmarshal(rr.Body.Bytes(), &gotCfg); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if gotCfg.Auth.PPPoE.Password != "***" || gotCfg.API.Secret != "***" {
		t.Fatalf("expected masked secrets, got pass=%q secret=%q", gotCfg.Auth.PPPoE.Password, gotCfg.API.Secret)
	}

	// 4. PUT /api/v1/config?start=0 with "***" must preserve original password and persist atomically
	gotCfg.Interface.VLANID = 45
	body, _ := json.Marshal(gotCfg)
	req = httptest.NewRequest(http.MethodPut, "/api/v1/config?start=0", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("Authorization", "Bearer my-secret-key")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT config failed (%d): %s", rr.Code, rr.Body.String())
	}
	if eng.Config().Auth.PPPoE.Password != "plain-pass" || eng.Config().Interface.VLANID != 45 {
		t.Fatalf("password preservation or VLAN update failed: %+v", eng.Config())
	}

	// 5. Hot-swappable external Web UI directory (Mihomo pattern)
	extDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(extDir, "index.html"), []byte("<html>CUSTOM-UI-MARKER</html>"), 0o644)
	updated := eng.Config()
	updated.UI.ExternalDir = extDir
	if err := eng.ApplyConfig(context.Background(), updated, false); err != nil {
		t.Fatalf("ApplyConfig external_dir: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "CUSTOM-UI-MARKER") {
		t.Fatalf("expected external UI override, got %d: %s", rr.Code, rr.Body.String())
	}
}
