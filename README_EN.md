<p align="center">
  <img src="./docs/public/logo.svg" width="96" height="96" alt="iptv-bridge logo" />
</p>

<h1 align="center">iptv-bridge</h1>

<p align="center">
  <strong>Universal, Cross-Platform, Zero-Dependency L2/L3 IPTV Access Gateway &amp; Zero-Knowledge STB Cloner</strong><br />
  Pure Go single binary for PPPoE · IPoE (DHCP Option 60/121/249) · 802.1Q VLAN · IGMPv2 — designed to pair effortlessly with <code>rtp2httpd</code> / <code>udpxy</code>
</p>

<p align="center">
  <a href="https://github.com/CoxxA/iptv-bridge/releases"><img src="https://img.shields.io/github/v/release/CoxxA/iptv-bridge?style=flat-square&color=2563eb" alt="Release"></a>
  <a href="https://github.com/CoxxA/iptv-bridge/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/CoxxA/iptv-bridge/ci.yml?style=flat-square&label=CI" alt="CI"></a>
  <a href="https://github.com/CoxxA/iptv-bridge/pkgs/container/iptv-bridge"><img src="https://img.shields.io/badge/Docker-GHCR-0ea5e9?style=flat-square&logo=docker&logoColor=white" alt="Docker"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/CoxxA/iptv-bridge?style=flat-square&color=10b981" alt="License"></a>
  <a href="./README.md"><img src="https://img.shields.io/badge/文档-简体中文-64748b?style=flat-square" alt="简体中文"></a>
</p>

<p align="center">
  <a href="./README.md">简体中文</a> · <strong>English</strong> · <a href="https://coxxa.github.io/iptv-bridge/">Documentation</a> · <a href="./docs/openapi.yaml">OpenAPI v1</a>
</p>

---

## Highlights

- **Single-NIC Zero-Knowledge STB Cloner**: Only **1 Ethernet port** required — connect directly to your ISP Set-Top Box for 5 seconds (or drop an offline `.pcap`/`.pcapng` capture) to clone PPPoE PAP credentials, raw IPoE DHCP Option 60/12/55/61/125 bytes, Option 121/249 classless static routes, and 802.1Q VLAN ID.
- **Zero-Conflict Isolated Virtual NIC**: Creates a dedicated policy-routed virtual interface (`iptv0` on Linux/Docker/NAS, `feth0` on macOS) without hijacking your host's default Internet gateway. Includes macOS anti-`PPPoE.kext` host-MAC offsetting and early-LCP frame buffering.
- **Six-Layer Decoupled Architecture (Mihomo Pattern)**: Versioned REST + SSE External Controller (`/api/v1/*`) with optional Bearer `api.secret`, hot-swappable `ui.external_dir`, `-tags no_webui` headless router builds, pluggable `Dialer` (`pppoe` / `ipoe` / `static`), and pluggable `Option60Encoder` (`raw` / `exec`).
- **Native Companion for `rtp2httpd` & `udpxy`**: Strictly L2/L3 gateway decoupling — new ISP multicast channels work automatically via IGMPv2 Join without re-cloning your STB.

---

## 30-Second Quick Start

### Docker Compose (Linux / Synology / fnOS / QNAP / Proxmox)

```bash
curl -fsSLO https://raw.githubusercontent.com/CoxxA/iptv-bridge/main/docker-compose.yml
docker compose up -d
```

Open **`http://<host-ip>:5141`** to clone your STB or upload a `.pcap` file in the guided Web Console.

### macOS (Homebrew)

```bash
brew install CoxxA/tap/iptv-bridge
sudo iptv-bridge run -c /opt/homebrew/etc/iptv-bridge/config.yaml
sudo iptv-bridge service install -c /opt/homebrew/etc/iptv-bridge/config.yaml
```

### Linux One-Line Installer

```bash
curl -fsSL https://raw.githubusercontent.com/CoxxA/iptv-bridge/main/scripts/install.sh | sudo sh
sudo iptv-bridge extract -i eth0 --write /etc/iptv-bridge/config.yaml
sudo iptv-bridge service install -c /etc/iptv-bridge/config.yaml
```

### Windows (Portable STB Cloner)

Download `iptv-bridge_*_windows_amd64.zip` from [Releases](https://github.com/CoxxA/iptv-bridge/releases):

```powershell
iptv-bridge.exe extract --pcap stb_boot.pcapng --write config.yaml
# Or live capture with Npcap installed:
iptv-bridge.exe extract -i "Ethernet" --write config.yaml
```

---

## Platform Matrix

| Platform | Full Gateway (`PPPoE`/`IPoE`/`IGMPv2`) | Single-NIC Live Cloner | Offline PCAP | System Service |
| :--- | :---: | :---: | :---: | :---: |
| **Linux / Docker / NAS** (`amd64/arm64/armv7/mipsle`) | ✅ (`iptv0`) | ✅ | ✅ | ✅ (`systemd`) |
| **macOS** (`Universal arm64+amd64`) | ✅ (`feth0`) | ✅ | ✅ | ✅ (`launchd`) |
| **Windows** (`amd64/arm64`) | ⏸ Use Linux/Docker | ✅ (Npcap) | ✅ | — |

---

## CLI Reference

```bash
iptv-bridge run -c config.yaml                        # Run gateway + Web Console (127.0.0.1:5141)
iptv-bridge run -c config.yaml --no-web               # Headless API-only mode
iptv-bridge run -c config.yaml --external-ui ./ui     # Hot-swap custom third-party Web UI
sudo iptv-bridge extract -i eth0 --write config.yaml  # Single-NIC live STB cloning
iptv-bridge extract --pcap cap.pcapng --write config.yaml  # Offline PCAP extraction
iptv-bridge doctor -c config.yaml --redact            # Redacted diagnostics for GitHub Issues
iptv-bridge status --api http://127.0.0.1:5141        # Live traffic & active IGMP channels
```

## Contributing & License

See [CONTRIBUTING.md](./CONTRIBUTING.md), [docs/openapi.yaml](./docs/openapi.yaml), and [presets/](./presets/). Released under the [MIT License](./LICENSE).
