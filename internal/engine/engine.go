package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/platform"
	"github.com/CoxxA/iptv-bridge/internal/proto"
	"github.com/CoxxA/iptv-bridge/internal/proto/extract"
	"github.com/CoxxA/iptv-bridge/internal/proto/igmp"
	"github.com/CoxxA/iptv-bridge/internal/proto/vlan"

	// Register built-in pluggable dialers
	_ "github.com/CoxxA/iptv-bridge/internal/proto/ipoe"
	_ "github.com/CoxxA/iptv-bridge/internal/proto/pppoe"
	_ "github.com/CoxxA/iptv-bridge/internal/proto/static"
)

// LogEntry is a structured log record streamed over SSE and retained in memory.
type LogEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

// Event is pushed over SSE (/api/v1/events) to decoupled Web UIs / clients.
type Event struct {
	Type string `json:"type"` // status | log | extract
	Data any    `json:"data"`
}

// StatusSnapshot is the canonical JSON status payload returned by /api/v1/status.
type StatusSnapshot struct {
	Configured     bool               `json:"configured"`
	Running        bool               `json:"running"`
	Platform       string             `json:"platform"`
	PhysicalIF     string             `json:"physical_if"`
	VirtualIF      string             `json:"virtual_if"`
	VLANID         uint16             `json:"vlan_id"`
	Dialer         proto.DialerStatus `json:"dialer"`
	ActiveChannels []string           `json:"active_channels"`
	AppliedRoutes  []string           `json:"applied_routes"`
	RxBytes        uint64             `json:"rx_bytes"`
	TxBytes        uint64             `json:"tx_bytes"`
	RxPackets      uint64             `json:"rx_packets"`
	TxPackets      uint64             `json:"tx_packets"`
	RxBps          uint64             `json:"rx_bps"`
	TxBps          uint64             `json:"tx_bps"`
	ExtractRunning bool               `json:"extract_running"`
	ExtractResult  *extract.Result    `json:"extract_result,omitempty"`
	StartedAt      time.Time          `json:"started_at"`
}

// Engine orchestrates the Platform HAL, pluggable Dialer, IGMP tracker, Hooks, and Extractor.
type Engine struct {
	mu            sync.RWMutex
	cfg           *config.Config
	cfgPath       string
	plat          platform.Platform
	dialer        proto.Dialer
	transport     platform.PacketTransport
	vnic          platform.VirtualNIC
	igmp          *igmp.Tracker
	sessionIP     net.IP
	peerMAC       net.HardwareAddr
	lastSpec      platform.RouteSpec
	appliedRoutes []string
	running       bool
	runCancel     context.CancelFunc
	startedAt     time.Time

	rxBytes   atomic.Uint64
	txBytes   atomic.Uint64
	rxPackets atomic.Uint64
	txPackets atomic.Uint64
	rxBps     atomic.Uint64
	txBps     atomic.Uint64

	logMu  sync.RWMutex
	logs   []LogEntry
	maxLog int

	subMu sync.Mutex
	subs  map[chan Event]struct{}

	extMu      sync.Mutex
	extRunning bool
	extCancel  context.CancelFunc
	extResult  *extract.Result

	stopCh   chan struct{}
	stopOnce sync.Once
}

func New(cfg *config.Config, cfgPath string, plat platform.Platform) *Engine {
	e := &Engine{
		cfg:       cfg,
		cfgPath:   cfgPath,
		plat:      plat,
		igmp:      igmp.NewTracker(25 * time.Second),
		startedAt: time.Now(),
		maxLog:    400,
		subs:      make(map[chan Event]struct{}),
		stopCh:    make(chan struct{}),
	}
	go e.rateLoop()
	return e
}

// Shutdown stops the bridge, any running extractor, and background engine loops.
func (e *Engine) Shutdown() {
	e.StopExtract()
	e.StopBridge()
	e.stopOnce.Do(func() {
		close(e.stopCh)
	})
}

func (e *Engine) Config() *config.Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := *e.cfg
	return &cp
}

func (e *Engine) ConfigPath() string { return e.cfgPath }

func (e *Engine) Log(level, msg string) {
	entry := LogEntry{Time: time.Now(), Level: level, Message: msg}
	e.logMu.Lock()
	e.logs = append(e.logs, entry)
	if len(e.logs) > e.maxLog {
		e.logs = e.logs[len(e.logs)-e.maxLog:]
	}
	e.logMu.Unlock()
	fmt.Printf("[%s] [%s] %s\n", entry.Time.Format("15:04:05"), level, msg)
	e.publish(Event{Type: "log", Data: entry})
}

func (e *Engine) RecentLogs() []LogEntry {
	e.logMu.RLock()
	defer e.logMu.RUnlock()
	out := make([]LogEntry, len(e.logs))
	copy(out, e.logs)
	return out
}

func (e *Engine) Subscribe() chan Event {
	ch := make(chan Event, 32)
	e.subMu.Lock()
	e.subs[ch] = struct{}{}
	e.subMu.Unlock()
	return ch
}

func (e *Engine) Unsubscribe(ch chan Event) {
	e.subMu.Lock()
	delete(e.subs, ch)
	e.subMu.Unlock()
	close(ch)
}

func (e *Engine) publish(ev Event) {
	e.subMu.Lock()
	defer e.subMu.Unlock()
	for ch := range e.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (e *Engine) rateLoop() {
	var prevRx, prevTx uint64
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-t.C:
			rx := e.rxBytes.Load()
			tx := e.txBytes.Load()
			e.rxBps.Store((rx - prevRx) * 8)
			e.txBps.Store((tx - prevTx) * 8)
			prevRx, prevTx = rx, tx
			e.publish(Event{Type: "status", Data: e.Status()})
		}
	}
}

// StartBridge launches the active Dialer and forwarding loops if configured.
func (e *Engine) StartBridge(parent context.Context) error {
	e.mu.Lock()
	cfg := *e.cfg
	if e.running {
		e.mu.Unlock()
		return nil
	}
	if !cfg.IsConfigured() {
		e.mu.Unlock()
		e.Log("info", "尚未完成配置，已进入向导待命模式，请打开 Web 控制台或运行 iptv-bridge init")
		return nil
	}
	if !e.plat.SupportsGateway() {
		e.mu.Unlock()
		e.Log("warn", fmt.Sprintf("当前平台 (%s) 仅支持机顶盒克隆器模式 (extract / Web 向导)", e.plat.Name()))
		return nil
	}
	if err := cfg.Validate(); err != nil {
		e.mu.Unlock()
		return err
	}
	stbMAC, err := net.ParseMAC(cfg.Interface.STBMAC)
	if err != nil {
		e.mu.Unlock()
		return err
	}
	hostMAC, err := cfg.ResolveHostMAC()
	if err != nil {
		e.mu.Unlock()
		return err
	}
	if err := e.plat.PreparePhysicalNIC(cfg.Interface.Physical, hostMAC); err != nil {
		e.mu.Unlock()
		return err
	}
	vnic, err := e.plat.CreateVirtualNIC(cfg.Interface.Virtual, stbMAC)
	if err != nil {
		e.mu.Unlock()
		return err
	}
	tr, err := e.plat.OpenTransport(cfg.Interface.Physical, platform.FilterSpec{
		Mode:   cfg.Auth.Mode,
		STBMAC: stbMAC,
		VLANID: cfg.Interface.VLANID,
	})
	if err != nil {
		_ = vnic.Close()
		e.mu.Unlock()
		return err
	}
	dialer, err := proto.NewDialer(&cfg, stbMAC)
	if err != nil {
		_ = tr.Close()
		_ = vnic.Close()
		e.mu.Unlock()
		return err
	}

	ctx, cancel := context.WithCancel(parent)
	e.dialer = dialer
	e.transport = tr
	e.vnic = vnic
	e.runCancel = cancel
	e.running = true
	e.mu.Unlock()

	sendFn := func(etherType uint16, dst net.HardwareAddr, payload []byte) error {
		raw := vlan.Wrap(dst, stbMAC, cfg.Interface.VLANID, etherType, payload)
		if err := tr.WriteFrame(raw); err != nil {
			return err
		}
		e.txBytes.Add(uint64(len(raw)))
		e.txPackets.Add(1)
		return nil
	}

	cb := proto.Callbacks{
		OnLog: func(level, msg string) { e.Log(level, msg) },
		OnUp: func(info proto.SessionInfo) {
			unicast := append([]string(nil), cfg.Routing.UnicastRoutes...)
			for _, rt := range info.ExtraRoutes {
				unicast = append(unicast, rt.Destination.String())
			}
			spec := platform.RouteSpec{
				IP:              info.IP,
				Mask:            info.Mask,
				Gateway:         info.Gateway,
				PeerMAC:         info.PeerMAC,
				MTU:             cfg.Routing.MTU,
				TableID:         cfg.Routing.TableID,
				MulticastRoutes: cfg.Routing.MulticastRoutes,
				UnicastRoutes:   unicast,
			}
			applied, err := e.plat.ConfigureNetwork(vnic, spec)
			if err != nil {
				e.Log("error", fmt.Sprintf("配置专网路由失败: %v", err))
				return
			}
			e.mu.Lock()
			e.sessionIP = info.IP
			e.peerMAC = info.PeerMAC
			e.lastSpec = spec
			e.appliedRoutes = applied
			e.mu.Unlock()
			e.Log("info", fmt.Sprintf("专网就绪: %s -> %s (%d 条路由已生效)", vnic.Name(), info.IP, len(applied)))
			e.runHooks("on_up", cfg.Hooks.OnUp)
			e.publish(Event{Type: "status", Data: e.Status()})
		},
		OnDown: func(reason string) {
			e.mu.Lock()
			e.sessionIP = nil
			e.mu.Unlock()
			e.Log("warn", "专网会话断开: "+reason)
			e.runHooks("on_down", cfg.Hooks.OnDown)
			e.publish(Event{Type: "status", Data: e.Status()})
		},
		OnIPv4Receive: func(ipPacket []byte) {
			e.rxBytes.Add(uint64(len(ipPacket)))
			e.rxPackets.Add(1)
			// Respond immediately to ISP IGMPv2 Queries (0x11)
			if qgrp, ok := igmp.ParseQuery(ipPacket); ok {
				e.mu.RLock()
				sip := e.sessionIP
				e.mu.RUnlock()
				if sip != nil {
					e.igmp.HandleQuery(time.Now(), sip, qgrp, func(_ uint8, _ net.IP, pkt []byte) {
						_ = dialer.SendIPv4(pkt)
					})
				}
				return
			}
			e.mu.RLock()
			pmac := e.peerMAC
			e.mu.RUnlock()
			_ = vnic.WriteIPv4(ipPacket, pmac)
		},
	}

	if err := dialer.Start(ctx, sendFn, cb); err != nil {
		e.StopBridge()
		return err
	}

	e.Log("info", fmt.Sprintf("iptv-bridge 已启动 (mode=%s, %s -> %s, vlan=%d)",
		cfg.Auth.Mode, cfg.Interface.Physical, vnic.Name(), cfg.Interface.VLANID))

	// Uplink RX loop (physical -> dialer)
	go func() {
		for {
			raw, err := tr.ReadFrame(ctx)
			if err != nil {
				return
			}
			fr, ok := vlan.Unwrap(raw)
			if !ok || fr.VLANID != cfg.Interface.VLANID {
				continue
			}
			dialer.HandleFrame(fr.EtherType, fr.Src, fr.Dst, fr.Payload)
		}
	}()

	// Virtual NIC TX loop (feth0/iptv0 -> dialer -> physical)
	go func() {
		for {
			pkt, err := vnic.ReadIPv4(ctx)
			if err != nil {
				return
			}
			_ = dialer.SendIPv4(pkt)
		}
	}()

	// IGMPv2 membership sync loop (200ms adaptive cadence)
	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				e.mu.RLock()
				sip := e.sessionIP
				e.mu.RUnlock()
				if sip == nil {
					continue
				}
				groups, err := e.plat.MulticastGroups(vnic.Name())
				if err != nil {
					continue
				}
				e.igmp.Sync(now, sip, groups, func(t uint8, grp net.IP, pkt []byte) {
					_ = dialer.SendIPv4(pkt)
					if t == igmp.TypeReport {
						e.Log("info", fmt.Sprintf("IGMP Join/Report: %s", grp))
					} else {
						e.Log("info", fmt.Sprintf("IGMP Leave: %s", grp))
					}
				})
			}
		}
	}()

	return nil
}

func (e *Engine) runHooks(phase string, cmds []string) {
	for _, cmdline := range cmds {
		if cmdline == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		out, err := exec.CommandContext(ctx, "/bin/sh", "-c", cmdline).CombinedOutput()
		cancel()
		if err != nil {
			e.Log("warn", fmt.Sprintf("hook %s (%s) 失败: %v %s", phase, cmdline, err, string(out)))
		} else {
			e.Log("info", fmt.Sprintf("hook %s 执行成功: %s", phase, cmdline))
		}
	}
}

// StopBridge cleanly leaves IGMP groups, sends PADT, removes isolated routes, and closes NICs.
func (e *Engine) StopBridge() {
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		return
	}
	cancel := e.runCancel
	dialer := e.dialer
	tr := e.transport
	vnic := e.vnic
	sip := e.sessionIP
	spec := e.lastSpec
	e.running = false
	e.runCancel = nil
	e.dialer = nil
	e.transport = nil
	e.vnic = nil
	e.sessionIP = nil
	e.appliedRoutes = nil
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if dialer != nil && sip != nil {
		e.igmp.LeaveAll(sip, func(_ uint8, _ net.IP, pkt []byte) {
			_ = dialer.SendIPv4(pkt)
		})
	}
	if dialer != nil {
		_ = dialer.Close()
	}
	if vnic != nil {
		_ = e.plat.CleanupNetwork(vnic.Name(), spec)
		_ = vnic.Close()
	}
	if tr != nil {
		_ = tr.Close()
	}
	e.Log("info", "iptv-bridge 守护引擎已安全停止")
}

// Reconnect triggers immediate redial / lease renew.
func (e *Engine) Reconnect() error {
	e.mu.RLock()
	d := e.dialer
	e.mu.RUnlock()
	if d == nil {
		return fmt.Errorf("bridge is not running")
	}
	d.Reconnect()
	return nil
}

// ApplyConfig validates, persists, and hot-reloads a new configuration.
func (e *Engine) ApplyConfig(parent context.Context, newCfg *config.Config, startAfter bool) error {
	newCfg.ApplyDefaults()
	// Preserve existing secrets if client sent redacted "***"
	e.mu.RLock()
	old := e.cfg
	e.mu.RUnlock()
	if newCfg.API.Secret == "***" {
		newCfg.API.Secret = old.API.Secret
	}
	if newCfg.Auth.PPPoE.Password == "***" {
		newCfg.Auth.PPPoE.Password = old.Auth.PPPoE.Password
	}
	if newCfg.Auth.IPoE.Option60Value == "***" {
		newCfg.Auth.IPoE.Option60Value = old.Auth.IPoE.Option60Value
	}
	if newCfg.IsConfigured() {
		if err := newCfg.Validate(); err != nil {
			return err
		}
	}
	if e.cfgPath != "" {
		if err := newCfg.SaveAtomic(e.cfgPath); err != nil {
			return err
		}
	}
	e.StopBridge()
	e.mu.Lock()
	e.cfg = newCfg
	e.mu.Unlock()
	e.Log("info", "新配置已保存并重载")
	if startAfter && newCfg.IsConfigured() {
		return e.StartBridge(parent)
	}
	return nil
}

// StartExtract runs live single-NIC STB cloning asynchronously and streams progress via SSE.
func (e *Engine) StartExtract(iface string, timeout time.Duration) error {
	e.extMu.Lock()
	if e.extRunning {
		e.extMu.Unlock()
		return fmt.Errorf("嗅探任务已在运行中")
	}
	if iface == "" {
		iface = e.Config().Interface.Physical
	}
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		e.extMu.Unlock()
		return fmt.Errorf("找不到网卡 %s: %w", iface, err)
	}
	tr, err := e.plat.OpenTransport(iface, platform.FilterSpec{Mode: "extract"})
	if err != nil {
		e.extMu.Unlock()
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	e.extRunning = true
	e.extCancel = cancel
	e.extResult = nil
	e.extMu.Unlock()

	e.Log("info", fmt.Sprintf("开始在单网口 %s 监听机顶盒（支持直连机顶盒或同交换机，请重启机顶盒）...", iface))
	e.publish(Event{Type: "extract", Data: map[string]any{"running": true, "iface": iface}})

	go func() {
		defer func() {
			_ = tr.Close()
			cancel()
			e.extMu.Lock()
			e.extRunning = false
			e.extCancel = nil
			res := e.extResult
			e.extMu.Unlock()
			e.publish(Event{Type: "extract", Data: map[string]any{"running": false, "result": res}})
		}()
		cloner := extract.NewCloner(ifc.HardwareAddr, tr.WriteFrame, func(msg string) {
			e.Log("info", "[extract] "+msg)
		})
		for {
			fr, err := tr.ReadFrame(ctx)
			if err != nil {
				if ctx.Err() != nil {
					e.Log("warn", "[extract] 嗅探已停止或超时")
				}
				return
			}
			if cloner.ProcessFrame(fr) {
				e.extMu.Lock()
				e.extResult = cloner.Result()
				e.extMu.Unlock()
				return
			}
		}
	}()
	return nil
}

func (e *Engine) StopExtract() {
	e.extMu.Lock()
	cancel := e.extCancel
	e.extMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (e *Engine) ExtractFromPCAP(r io.Reader) (*extract.Result, error) {
	res, err := extract.FromPCAP(r)
	if err != nil {
		return nil, err
	}
	e.extMu.Lock()
	e.extResult = res
	e.extMu.Unlock()
	e.Log("info", fmt.Sprintf("离线 PCAP 解析成功: mode=%s, mac=%s, vlan=%d", res.Mode, res.STBMAC, res.VLANID))
	e.publish(Event{Type: "extract", Data: map[string]any{"running": false, "result": res}})
	return res, nil
}

func (e *Engine) Doctor(redact bool) []platform.DoctorItem {
	cfg := e.Config()
	items := []platform.DoctorItem{
		{Name: "platform", Status: "info", Message: fmt.Sprintf("%s (gateway_supported=%v)", e.plat.Name(), e.plat.SupportsGateway())},
	}
	if cfg.IsConfigured() {
		if err := cfg.Validate(); err != nil {
			items = append(items, platform.DoctorItem{Name: "config", Status: "fail", Message: err.Error()})
		} else {
			items = append(items, platform.DoctorItem{Name: "config", Status: "pass", Message: fmt.Sprintf("mode=%s vlan=%d mtu=%d", cfg.Auth.Mode, cfg.Interface.VLANID, cfg.Routing.MTU)})
		}
	} else {
		items = append(items, platform.DoctorItem{Name: "config", Status: "warn", Message: "尚未完成配置，请通过 Web 向导或 iptv-bridge init 配置"})
	}
	items = append(items, e.plat.DoctorChecks(cfg, redact)...)
	return items
}

func (e *Engine) Status() StatusSnapshot {
	e.mu.RLock()
	cfg := *e.cfg
	running := e.running
	dialer := e.dialer
	routes := append([]string(nil), e.appliedRoutes...)
	e.mu.RUnlock()

	var ds proto.DialerStatus
	if dialer != nil {
		ds = dialer.Status()
	} else {
		ds = proto.DialerStatus{Mode: cfg.Auth.Mode, State: "stopped"}
		if !cfg.IsConfigured() {
			ds.State = "unconfigured"
		}
	}

	e.extMu.Lock()
	extRun := e.extRunning
	extRes := e.extResult
	e.extMu.Unlock()

	return StatusSnapshot{
		Configured:     cfg.IsConfigured(),
		Running:        running,
		Platform:       e.plat.Name(),
		PhysicalIF:     cfg.Interface.Physical,
		VirtualIF:      cfg.Interface.Virtual,
		VLANID:         cfg.Interface.VLANID,
		Dialer:         ds,
		ActiveChannels: e.igmp.ActiveGroups(),
		AppliedRoutes:  routes,
		RxBytes:        e.rxBytes.Load(),
		TxBytes:        e.txBytes.Load(),
		RxPackets:      e.rxPackets.Load(),
		TxPackets:      e.txPackets.Load(),
		RxBps:          e.rxBps.Load(),
		TxBps:          e.txBps.Load(),
		ExtractRunning: extRun,
		ExtractResult:  extRes,
		StartedAt:      e.startedAt,
	}
}
