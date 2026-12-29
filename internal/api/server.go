package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/engine"
	"github.com/CoxxA/iptv-bridge/internal/platform"
	"github.com/CoxxA/iptv-bridge/internal/version"
	"github.com/CoxxA/iptv-bridge/web"
)

// Server exposes the completely decoupled External Controller REST + SSE API (/api/v1/*)
// and optionally serves either a custom ui.external_dir or the embedded default Web UI.
type Server struct {
	eng     *engine.Engine
	baseCtx context.Context
	httpSrv *http.Server
}

func NewServer(baseCtx context.Context, eng *engine.Engine) *Server {
	s := &Server{
		eng:     eng,
		baseCtx: baseCtx,
	}
	return s
}

// Handler returns the root http.Handler (exported for unit tests and embedding).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Decoupled REST + SSE API v1
	mux.HandleFunc("/api/v1/version", s.wrapAPI(s.handleVersion))
	mux.HandleFunc("/api/v1/status", s.wrapAPI(s.handleStatus))
	mux.HandleFunc("/api/v1/events", s.wrapAPI(s.handleEvents))
	mux.HandleFunc("/api/v1/logs", s.wrapAPI(s.handleLogs))
	mux.HandleFunc("/api/v1/interfaces", s.wrapAPI(s.handleInterfaces))
	mux.HandleFunc("/api/v1/config", s.wrapAPI(s.handleConfig))
	mux.HandleFunc("/api/v1/reconnect", s.wrapAPI(s.handleReconnect))
	mux.HandleFunc("/api/v1/extract/start", s.wrapAPI(s.handleExtractStart))
	mux.HandleFunc("/api/v1/extract/stop", s.wrapAPI(s.handleExtractStop))
	mux.HandleFunc("/api/v1/extract/pcap", s.wrapAPI(s.handleExtractPCAP))
	mux.HandleFunc("/api/v1/doctor", s.wrapAPI(s.handleDoctor))

	// Decoupled UI static mount (hot-swappable via ui.external_dir or disabled via ui.enabled / -tags no_webui)
	mux.HandleFunc("/", s.handleUI)
	return mux
}

func (s *Server) Start(listenAddr string) error {
	if listenAddr == "" {
		listenAddr = s.eng.Config().API.Listen
	}
	s.httpSrv = &http.Server{
		Addr:              listenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	s.eng.Log("info", fmt.Sprintf("External Controller API 已监听: http://%s (Web UI enabled=%v)", listenAddr, s.eng.Config().UI.Enabled))
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.eng.Log("error", fmt.Sprintf("HTTP 服务异常退出: %v", err))
		}
	}()
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) wrapAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := s.eng.Config()

		// CORS headers (enables third-party / remote Web UI dashboards like Metacubexd)
		origin := cfg.API.CORSAllowOrigin
		if origin == "" {
			origin = "*"
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// Optional LAN-only guard
		if cfg.API.LANOnly && !isPrivateRemoteAddr(r.RemoteAddr) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "access restricted to localhost/LAN (api.lan_only=true)"})
			return
		}

		// Optional Bearer token authentication (also accepts ?token= for EventSource SSE)
		if cfg.API.Secret != "" {
			token := extractToken(r)
			if subtle.ConstantTimeCompare([]byte(token), []byte(cfg.API.Secret)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="iptv-bridge"`)
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized: invalid or missing api.secret"})
				return
			}
		}

		next(w, r)
	}
}

func extractToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return strings.TrimSpace(r.URL.Query().Get("token"))
}

func isPrivateRemoteAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	// RFC 6598 Carrier-Grade NAT (100.64.0.0/10, e.g. Tailscale)
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, version.Current(web.Embedded()))
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": s.eng.RecentLogs()})
}

func (s *Server) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	list, err := platform.ListInterfaces()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"interfaces": list})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.eng.Config()
		if r.URL.Query().Get("redact") == "1" {
			writeJSON(w, http.StatusOK, cfg.Redacted())
			return
		}
		writeJSON(w, http.StatusOK, cfg.SanitizedForAPI())
	case http.MethodPut:
		var incoming config.Config
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read body"})
			return
		}
		if err := json.Unmarshal(body, &incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid JSON: %v", err)})
			return
		}
		startAfter := r.URL.Query().Get("start") != "0"
		if err := s.eng.ApplyConfig(s.baseCtx, &incoming, startAfter); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"config": s.eng.Config().SanitizedForAPI(),
			"status": s.eng.Status(),
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleReconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if err := s.eng.Reconnect(); err != nil {
		// If bridge isn't running yet but config is ready, attempt StartBridge
		if s.eng.Config().IsConfigured() {
			if startErr := s.eng.StartBridge(s.baseCtx); startErr != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": startErr.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "bridge started"})
			return
		}
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "reconnect triggered"})
}

func (s *Server) handleExtractStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Interface      string `json:"interface"`
		TimeoutSeconds int    `json:"timeout_seconds"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if err := s.eng.StartExtract(req.Interface, timeout); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": true})
}

func (s *Server) handleExtractStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	s.eng.StopExtract()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": false})
}

func (s *Server) handleExtractPCAP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	const maxSize = 64 << 20 // 64 MiB PCAP limit
	var reader io.Reader
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(maxSize); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid multipart upload: %v", err)})
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing multipart form field 'file'"})
			return
		}
		defer file.Close()
		reader = io.LimitReader(file, maxSize)
	} else {
		reader = io.LimitReader(r.Body, maxSize)
	}
	res, err := s.eng.ExtractFromPCAP(reader)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	redact := r.URL.Query().Get("redact") == "1" || strings.EqualFold(r.URL.Query().Get("redact"), "true")
	items := s.eng.Doctor(redact)
	writeJSON(w, http.StatusOK, map[string]any{
		"redact": redact,
		"items":  items,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	sub := s.eng.Subscribe()
	defer s.eng.Unsubscribe(sub)

	// Send initial status snapshot immediately
	writeSSE(w, flusher, engine.Event{Type: "status", Data: s.eng.Status()})

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case ev, ok := <-sub:
			if !ok {
				return
			}
			writeSSE(w, flusher, ev)
		}
	}
}

func writeSSE(w http.ResponseWriter, flusher http.Flusher, ev engine.Event) {
	b, err := json.Marshal(ev.Data)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, b)
	flusher.Flush()
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	cfg := s.eng.Config()
	if cfg.API.LANOnly && !isPrivateRemoteAddr(r.RemoteAddr) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "access restricted to localhost/LAN"})
		return
	}
	if !cfg.UI.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{
			"service": "iptv-bridge",
			"ui":      "disabled (headless API mode)",
			"api":     "/api/v1/status",
		})
		return
	}
	// Priority 1: User-provided hot-swappable third-party Web UI directory (Mihomo external-ui pattern)
	if extDir := strings.TrimSpace(cfg.UI.ExternalDir); extDir != "" {
		if info, err := os.Stat(extDir); err == nil && info.IsDir() {
			serveStaticDir(w, r, extDir)
			return
		}
	}
	// Priority 2: Embedded official default Web UI
	fsys, err := web.FS()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"service": "iptv-bridge",
			"ui":      "not embedded (-tags no_webui); configure ui.external_dir or connect via /api/v1/*",
			"api":     "/api/v1/status",
		})
		return
	}
	http.FileServer(http.FS(fsys)).ServeHTTP(w, r)
}

func serveStaticDir(w http.ResponseWriter, r *http.Request, dir string) {
	cleaned := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
	if cleaned == "." || cleaned == "" {
		cleaned = "index.html"
	}
	full := filepath.Join(dir, cleaned)
	if !strings.HasPrefix(full, filepath.Clean(dir)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, err := os.Stat(full); err == nil {
		http.ServeFile(w, r, full)
		return
	}
	// SPA fallback to index.html
	http.ServeFile(w, r, filepath.Join(dir, "index.html"))
}
