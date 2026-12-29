package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/CoxxA/iptv-bridge/internal/api"
	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/engine"
	"github.com/CoxxA/iptv-bridge/internal/platform"
	"github.com/CoxxA/iptv-bridge/internal/proto/extract"
	"github.com/CoxxA/iptv-bridge/internal/service"
	"github.com/CoxxA/iptv-bridge/internal/version"
	"github.com/CoxxA/iptv-bridge/web"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "run":
		err = cmdRun(args)
	case "extract":
		err = cmdExtract(args)
	case "init":
		err = cmdInit(args)
	case "status":
		err = cmdStatus(args)
	case "doctor":
		err = cmdDoctor(args)
	case "service":
		err = cmdService(args)
	case "version", "-v", "--version":
		err = cmdVersion(args)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", sub)
		printUsage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`iptv-bridge %s — Universal cross-platform L2/L3 IPTV access gateway (PPPoE / IPoE / VLAN / IGMPv2)

Usage:
  iptv-bridge <command> [flags]

Commands:
  run        Run the IPTV gateway daemon and decoupled External Controller API / Web UI
  extract    Zero-knowledge STB cloner (single-NIC live spoofing OR offline .pcap/.pcapng)
  init       Interactive terminal configuration wizard
  status     Query live gateway status from the External Controller API
  doctor     Run environment, NIC, route, and config diagnostics (--redact for GitHub Issues)
  service    Manage background system service (install|uninstall|start|stop|restart|status)
  version    Print version and build metadata

Examples:
  iptv-bridge run -c config.yaml
  sudo iptv-bridge extract -i eth0 --write config.yaml
  iptv-bridge extract --pcap stb_boot.pcapng --write config.yaml
  iptv-bridge doctor -c config.yaml --redact
`, version.Version)
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("c", service.DefaultConfigPath(), "path to config.yaml")
	listen := fs.String("listen", "", "override api.listen (e.g. 0.0.0.0:5141)")
	noWeb := fs.Bool("no-web", false, "disable built-in Web UI (headless API-only mode)")
	extUI := fs.String("external-ui", "", "override ui.external_dir to serve a custom Web UI")
	secret := fs.String("secret", "", "override api.secret Bearer token")
	_ = fs.Parse(args)

	cfg, exists, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *listen != "" {
		cfg.API.Listen = *listen
	}
	if *noWeb {
		cfg.UI.Enabled = false
	}
	if *extUI != "" {
		cfg.UI.ExternalDir = *extUI
		cfg.UI.Enabled = true
	}
	if *secret != "" {
		cfg.API.Secret = *secret
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	plat := platform.Current()
	eng := engine.New(cfg, *cfgPath, plat)
	defer eng.Shutdown()

	if !exists {
		eng.Log("info", fmt.Sprintf("未找到配置文件 %s，将使用向导待命模式启动（保存配置时自动创建）", *cfgPath))
	}

	srv := api.NewServer(ctx, eng)
	if err := srv.Start(cfg.API.Listen); err != nil {
		return err
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	if cfg.IsConfigured() {
		if err := eng.StartBridge(ctx); err != nil {
			eng.Log("error", fmt.Sprintf("启动专网网关失败: %v（Web 控制台与 API 仍可访问以排查/修改配置）", err))
		}
	}

	<-ctx.Done()
	eng.Log("info", "收到退出信号，正在安全释放专网会话、IGMP 组播组及隔离路由...")
	return nil
}

func cmdExtract(args []string) error {
	fs := flag.NewFlagSet("extract", flag.ExitOnError)
	iface := fs.String("i", "", "physical NIC to capture STB frames on (single NIC works!)")
	pcapPath := fs.String("pcap", "", "offline .pcap or .pcapng file path (no sudo / no live STB required)")
	timeout := fs.Duration("timeout", 90*time.Second, "capture timeout for live extraction")
	writePath := fs.String("write", "", "save extracted profile directly to config.yaml")
	asJSON := fs.Bool("json", false, "output result as JSON")
	_ = fs.Parse(args)

	var res *extract.Result

	if *pcapPath != "" {
		f, err := os.Open(*pcapPath)
		if err != nil {
			return fmt.Errorf("open pcap %s: %w", *pcapPath, err)
		}
		defer f.Close()
		res, err = extract.FromPCAP(f)
		if err != nil {
			return err
		}
	} else {
		if *iface == "" {
			ifaces, _ := platform.ListInterfaces()
			fmt.Println("Available interfaces:")
			for _, it := range ifaces {
				fmt.Printf("  - %-10s (%s) up=%v\n", it.Name, it.MAC, it.Up)
			}
			return fmt.Errorf("please specify -i <interface> for live capture, or --pcap <file.pcap> for offline extraction")
		}
		ifc, err := net.InterfaceByName(*iface)
		if err != nil {
			return fmt.Errorf("interface %s not found: %w", *iface, err)
		}
		plat := platform.Current()
		tr, err := plat.OpenTransport(*iface, platform.FilterSpec{Mode: "extract"})
		if err != nil {
			return err
		}
		defer tr.Close()

		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		ctx, tcancel := context.WithTimeout(ctx, *timeout)
		defer tcancel()

		fmt.Printf("Listening on single NIC %s (%s) for STB boot frames (timeout=%s)...\n", *iface, ifc.HardwareAddr, *timeout)
		fmt.Println("Tip: Connect the STB directly to this NIC (or on the same switch with ONT disconnected), then power-cycle the STB.")

		cloner := extract.NewCloner(ifc.HardwareAddr, tr.WriteFrame, func(msg string) {
			fmt.Println(" ", msg)
		})
		for {
			raw, err := tr.ReadFrame(ctx)
			if err != nil {
				return fmt.Errorf("extraction timed out or cancelled before credentials were captured")
			}
			if cloner.ProcessFrame(raw) {
				res = cloner.Result()
				break
			}
		}
	}

	if *writePath != "" {
		base, _, _ := config.Load(*writePath)
		newCfg := res.ToConfig(base, *iface)
		if err := newCfg.SaveAtomic(*writePath); err != nil {
			return fmt.Errorf("save config %s: %w", *writePath, err)
		}
		fmt.Fprintf(os.Stderr, "Saved cloned STB configuration to %s (0600)\n", *writePath)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	fmt.Println("\n=== Cloned STB Profile ===")
	fmt.Printf("Mode:      %s\n", res.Mode)
	fmt.Printf("VLAN ID:   %d\n", res.VLANID)
	fmt.Printf("STB MAC:   %s\n", res.STBMAC)
	fmt.Printf("Host MAC:  %s\n", res.HostMAC)
	if res.Mode == "pppoe" {
		fmt.Printf("Username:  %s\n", res.Username)
		fmt.Printf("Password:  %s\n", res.Password)
	} else {
		fmt.Printf("Option 60: %s\n", res.Option60Raw)
		if res.Option60ASCII != "" {
			fmt.Printf("Opt60 TXT: %s\n", res.Option60ASCII)
		}
		if res.Hostname != "" {
			fmt.Printf("Hostname:  %s\n", res.Hostname)
		}
		if len(res.DHCPRoutes) > 0 {
			fmt.Printf("Routes:    %s\n", strings.Join(res.DHCPRoutes, ", "))
		}
	}
	return nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	cfgPath := fs.String("c", "config.yaml", "destination config.yaml path")
	_ = fs.Parse(args)

	cfg, _, _ := config.Load(*cfgPath)
	r := bufio.NewReader(os.Stdin)
	prompt := func(label, def string) string {
		fmt.Printf("%s [%s]: ", label, def)
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}

	fmt.Println("=== iptv-bridge Interactive Setup Wizard ===")
	if ifaces, err := platform.ListInterfaces(); err == nil && len(ifaces) > 0 {
		fmt.Println("Detected NICs:")
		for _, it := range ifaces {
			fmt.Printf("  - %-10s (%s)\n", it.Name, it.MAC)
		}
	}
	cfg.Interface.Physical = prompt("Physical NIC connected to ONT/IPTV", cfg.Interface.Physical)
	cfg.Interface.Virtual = prompt("Isolated Virtual NIC name", cfg.Interface.Virtual)
	cfg.Interface.STBMAC = prompt("Cloned STB MAC (aa:bb:cc:dd:ee:01)", cfg.Interface.STBMAC)
	cfg.Interface.HostMAC = prompt("Physical NIC Host MAC ('auto' recommended)", cfg.Interface.HostMAC)
	vlanStr := prompt("802.1Q VLAN ID (0 for untagged)", strconv.Itoa(int(cfg.Interface.VLANID)))
	if v, err := strconv.Atoi(vlanStr); err == nil && v >= 0 && v <= 4094 {
		cfg.Interface.VLANID = uint16(v)
	}
	cfg.Auth.Mode = strings.ToLower(prompt("Auth Mode (pppoe / ipoe / static)", cfg.Auth.Mode))
	switch cfg.Auth.Mode {
	case "pppoe":
		cfg.Auth.PPPoE.Username = prompt("PPPoE Username", cfg.Auth.PPPoE.Username)
		cfg.Auth.PPPoE.Password = prompt("PPPoE Password", cfg.Auth.PPPoE.Password)
	case "ipoe":
		cfg.Auth.IPoE.Option60Value = prompt("DHCP Option 60 (ASCII or hex:...)", cfg.Auth.IPoE.Option60Value)
		cfg.Auth.IPoE.Hostname = prompt("DHCP Hostname (Opt 12, optional)", cfg.Auth.IPoE.Hostname)
	case "static":
		cfg.Auth.Static.CIDR = prompt("Static CIDR (e.g. 10.0.0.2/24)", cfg.Auth.Static.CIDR)
		cfg.Auth.Static.Gateway = prompt("Static Gateway (optional)", cfg.Auth.Static.Gateway)
	}
	cfg.API.Listen = prompt("Web UI / API listen address", cfg.API.Listen)
	cfg.API.Secret = prompt("API Bearer secret (leave empty for local LAN no-auth)", cfg.API.Secret)

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validation failed: %w", err)
	}
	if err := cfg.SaveAtomic(*cfgPath); err != nil {
		return err
	}
	fmt.Printf("\nConfiguration saved cleanly to %s (permissions 0600).\n", *cfgPath)
	fmt.Printf("Start now with: sudo iptv-bridge run -c %s\n", *cfgPath)
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	apiURL := fs.String("api", "http://127.0.0.1:5141", "External Controller API base URL")
	secret := fs.String("secret", "", "API Bearer secret")
	asJSON := fs.Bool("json", false, "output raw JSON")
	_ = fs.Parse(args)

	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(*apiURL, "/")+"/api/v1/status", nil)
	if err != nil {
		return err
	}
	if *secret != "" {
		req.Header.Set("Authorization", "Bearer "+*secret)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", *apiURL, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if *asJSON {
		fmt.Println(string(body))
		return nil
	}
	var st engine.StatusSnapshot
	if err := json.Unmarshal(body, &st); err != nil {
		return err
	}
	fmt.Printf("Platform:   %s\n", st.Platform)
	fmt.Printf("State:      %s (mode=%s, running=%v)\n", st.Dialer.State, st.Dialer.Mode, st.Running)
	fmt.Printf("Interfaces: %s -> %s (VLAN %d)\n", st.PhysicalIF, st.VirtualIF, st.VLANID)
	fmt.Printf("IPTV IP:    %s\n", st.Dialer.IP)
	fmt.Printf("Traffic:    RX %d bps (%d B) / TX %d bps (%d B)\n", st.RxBps, st.RxBytes, st.TxBps, st.TxBytes)
	fmt.Printf("Channels:   %d active %v\n", len(st.ActiveChannels), st.ActiveChannels)
	return nil
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	cfgPath := fs.String("c", service.DefaultConfigPath(), "path to config.yaml")
	redact := fs.Bool("redact", false, "redact MAC addresses and secrets for safe sharing in GitHub Issues")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	cfg, _, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	eng := engine.New(cfg, *cfgPath, platform.Current())
	defer eng.Shutdown()
	items := eng.Doctor(*redact)

	if *asJSON {
		out := map[string]any{
			"version": version.Current(web.Embedded()),
			"redact":  *redact,
			"items":   items,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	var pass, warn, fail int
	fmt.Printf("iptv-bridge doctor (%s, redact=%v)\n", version.Version, *redact)
	for _, it := range items {
		switch it.Status {
		case "pass":
			pass++
		case "warn":
			warn++
		case "fail":
			fail++
		}
		fmt.Printf("  [%-4s] %-16s %s\n", strings.ToUpper(it.Status), it.Name, it.Message)
	}
	fmt.Printf("\nSummary: PASS=%d WARN=%d FAIL=%d\n", pass, warn, fail)
	if fail > 0 {
		return fmt.Errorf("%d check(s) failed", fail)
	}
	return nil
}

func cmdService(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: iptv-bridge service <install|uninstall|start|stop|restart|status> [-c config.yaml]")
	}
	action := args[0]
	fs := flag.NewFlagSet("service", flag.ExitOnError)
	cfgPath := fs.String("c", service.DefaultConfigPath(), "path to config.yaml")
	_ = fs.Parse(args[1:])

	out, err := service.Manage(action, "", *cfgPath)
	if err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

func cmdVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	info := version.Current(web.Embedded())
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(info)
	}
	fmt.Printf("iptv-bridge %s (commit=%s, date=%s, %s, %s/%s, webui=%v)\n",
		info.Version, info.Commit, info.Date, info.GoVersion, info.OS, info.Arch, info.WebUIEnabled)
	return nil
}
