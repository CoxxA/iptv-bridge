package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	darwinLabel     = "com.coxxa.iptv-bridge"
	darwinPlistPath = "/Library/LaunchDaemons/com.coxxa.iptv-bridge.plist"
	darwinNewsyslog = "/etc/newsyslog.d/iptv-bridge.conf"
	darwinLogPath   = "/var/log/iptv-bridge.log"
	linuxUnitPath   = "/etc/systemd/system/iptv-bridge.service"
)

// Manage handles system service lifecycle: install | uninstall | start | stop | restart | status.
func Manage(action, binPath, configPath string) (string, error) {
	if binPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		binPath, _ = filepath.Abs(exe)
	}
	if configPath == "" {
		configPath = DefaultConfigPath()
	}
	configPath, _ = filepath.Abs(configPath)

	switch runtime.GOOS {
	case "darwin":
		return manageDarwin(action, binPath, configPath)
	case "linux":
		return manageLinux(action, binPath, configPath)
	default:
		return "", fmt.Errorf("system service management is supported on macOS (launchd) and Linux (systemd), not %s", runtime.GOOS)
	}
}

func DefaultConfigPath() string {
	switch runtime.GOOS {
	case "darwin":
		if _, err := os.Stat("/opt/homebrew/etc"); err == nil {
			return "/opt/homebrew/etc/iptv-bridge/config.yaml"
		}
		return "/usr/local/etc/iptv-bridge/config.yaml"
	case "linux":
		return "/etc/iptv-bridge/config.yaml"
	default:
		return "config.yaml"
	}
}

func RenderDarwinPlist(binPath, configPath string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
        <string>run</string>
        <string>-c</string>
        <string>%s</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>StandardOutPath</key>
    <string>%s</string>
    <key>StandardErrorPath</key>
    <string>%s</string>
</dict>
</plist>
`, darwinLabel, binPath, configPath, darwinLogPath, darwinLogPath)
}

func RenderLinuxSystemdUnit(binPath, configPath string) string {
	return fmt.Sprintf(`[Unit]
Description=iptv-bridge Universal L2/L3 IPTV Access Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s run -c %s
Restart=always
RestartSec=5
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, binPath, configPath)
}

func manageDarwin(action, binPath, configPath string) (string, error) {
	switch action {
	case "install":
		plist := RenderDarwinPlist(binPath, configPath)
		if err := os.WriteFile(darwinPlistPath, []byte(plist), 0o644); err != nil {
			return "", fmt.Errorf("write %s (need sudo): %w", darwinPlistPath, err)
		}
		// Install automatic log rotation via newsyslog
		nsCfg := fmt.Sprintf("%s 644 3 2048 * JN\n", darwinLogPath)
		_ = os.WriteFile(darwinNewsyslog, []byte(nsCfg), 0o644)
		_ = exec.Command("launchctl", "bootout", "system/"+darwinLabel).Run()
		if out, err := exec.Command("launchctl", "bootstrap", "system", darwinPlistPath).CombinedOutput(); err != nil {
			return "", fmt.Errorf("launchctl bootstrap failed: %v %s", err, strings.TrimSpace(string(out)))
		}
		return fmt.Sprintf("Installed and started launchd daemon (%s)", darwinPlistPath), nil
	case "uninstall":
		_ = exec.Command("launchctl", "bootout", "system/"+darwinLabel).Run()
		_ = os.Remove(darwinPlistPath)
		_ = os.Remove(darwinNewsyslog)
		return "Uninstalled launchd daemon", nil
	case "start":
		out, err := exec.Command("launchctl", "bootstrap", "system", darwinPlistPath).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
		}
		return "Started " + darwinLabel, nil
	case "stop":
		out, err := exec.Command("launchctl", "bootout", "system/"+darwinLabel).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
		}
		return "Stopped " + darwinLabel, nil
	case "restart":
		out, err := exec.Command("launchctl", "kickstart", "-k", "system/"+darwinLabel).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
		}
		return "Restarted " + darwinLabel, nil
	case "status":
		out, err := exec.Command("launchctl", "print", "system/"+darwinLabel).CombinedOutput()
		if err != nil {
			return "stopped / not loaded", nil
		}
		return string(out), nil
	default:
		return "", fmt.Errorf("unknown service action %q (use install|uninstall|start|stop|restart|status)", action)
	}
}

func manageLinux(action, binPath, configPath string) (string, error) {
	switch action {
	case "install":
		unit := RenderLinuxSystemdUnit(binPath, configPath)
		if err := os.WriteFile(linuxUnitPath, []byte(unit), 0o644); err != nil {
			return "", fmt.Errorf("write %s (need root): %w", linuxUnitPath, err)
		}
		_ = exec.Command("systemctl", "daemon-reload").Run()
		if out, err := exec.Command("systemctl", "enable", "--now", "iptv-bridge").CombinedOutput(); err != nil {
			return "", fmt.Errorf("systemctl enable failed: %v %s", err, strings.TrimSpace(string(out)))
		}
		return fmt.Sprintf("Installed and started systemd service (%s)", linuxUnitPath), nil
	case "uninstall":
		_ = exec.Command("systemctl", "disable", "--now", "iptv-bridge").Run()
		_ = os.Remove(linuxUnitPath)
		_ = exec.Command("systemctl", "daemon-reload").Run()
		return "Uninstalled systemd service", nil
	case "start", "stop", "restart":
		out, err := exec.Command("systemctl", action, "iptv-bridge").CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
		}
		return fmt.Sprintf("Executed systemctl %s iptv-bridge", action), nil
	case "status":
		out, _ := exec.Command("systemctl", "status", "--no-pager", "iptv-bridge").CombinedOutput()
		return string(out), nil
	default:
		return "", fmt.Errorf("unknown service action %q (use install|uninstall|start|stop|restart|status)", action)
	}
}
