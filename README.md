<p align="center">
  <img src="./docs/public/logo.svg" width="96" height="96" alt="iptv-bridge logo" />
</p>

<h1 align="center">iptv-bridge</h1>

<p align="center">
  <strong>通用、跨平台、零依赖的 L2/L3 IPTV 专网接入网关与零知识机顶盒克隆器</strong><br />
  单二进制搞定全国电信 / 联通 / 移动 IPTV（PPPoE · IPoE Option 60 · 802.1Q VLAN · IGMPv2），完美搭配 <code>rtp2httpd</code> / <code>udpxy</code>
</p>

<p align="center">
  <a href="https://github.com/CoxxA/iptv-bridge/releases"><img src="https://img.shields.io/github/v/release/CoxxA/iptv-bridge?style=flat-square&color=2563eb" alt="Release"></a>
  <a href="https://github.com/CoxxA/iptv-bridge/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/CoxxA/iptv-bridge/ci.yml?style=flat-square&label=CI" alt="CI"></a>
  <a href="https://github.com/CoxxA/iptv-bridge/pkgs/container/iptv-bridge"><img src="https://img.shields.io/badge/Docker-GHCR-0ea5e9?style=flat-square&logo=docker&logoColor=white" alt="Docker"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/CoxxA/iptv-bridge?style=flat-square&color=10b981" alt="License"></a>
  <a href="./README_EN.md"><img src="https://img.shields.io/badge/Docs-English-64748b?style=flat-square" alt="English"></a>
</p>

<p align="center">
  <strong>中文</strong> · <a href="./README_EN.md">English</a> · <a href="https://coxxa.github.io/iptv-bridge/">在线文档</a> · <a href="./docs/openapi.yaml">OpenAPI v1</a>
</p>

---

## 为什么选择 `iptv-bridge`？

家庭组播 IPTV 通常需要用路由器折腾复杂的 VLAN / PPPoE / DHCP Option 60 / IGMP Proxy，甚至在 macOS / NAS / Docker 宿主机上根本无法同时保留正常上网与运营商专网隔离。

`iptv-bridge` 采用 **纯 Go (`CGO_ENABLED=0`)** 打造，将运营商 IPTV 专网封装为一张**零冲突、自动路由隔离的虚拟网卡（`iptv0` / `feth0`）**：

- **单网口零知识克隆**：无需双网口！用 1 个网口直连机顶盒 5 秒（或直接拖入 `.pcap` / `.pcapng` 抓包），自动提取 **PPPoE PAP 账号密码**、**IPoE DHCP Option 60/12/55/61/125 原始字节**、**Option 121/249 静态路由** 与 **802.1Q VLAN ID**。
- **零冲突隔离虚拟网卡**：Linux/Docker/NAS 自动创建 `iptv0` + 策略路由表（`table 100`）；macOS 原生用户态 BPF + `feth0` + 防内核 `PPPoE.kext` 抢答（自动 `host_mac` 偏移 & 0.7ms 早到 LCP 缓冲），**绝不劫持宿主机公网默认网关**。
- **六层解耦架构（Mihomo 范式）**：核心与 Web UI 通过版本化 REST + SSE API (`/api/v1/*`) 彻底解耦，支持 `api.secret` 鉴权、`ui.external_dir` 外部面板热替换、`-tags no_webui` 无头裁剪、可插拔认证拨号器与地区 Option 60 编码插件。
- **天生契合 `rtp2httpd` / `udpxy`**：不写死地区频道爬虫，运营商新增频道时播放器切台自动触发 IGMPv2 Join，克隆一次即可长期稳定运行。

---

## 30 秒快速开始

### 1. Docker Compose（Linux / 群晖 / 飞牛 / 威联通 / PVE）

```bash
curl -fsSLO https://raw.githubusercontent.com/CoxxA/iptv-bridge/main/docker-compose.yml
docker compose up -d
```

打开 **`http://<宿主机IP>:5141`**，在内置 Web 向导中完成机顶盒一键克隆或上传 `.pcap`，下游 `rtp2httpd` 即刻通过 `iptv0` 接管全屋组播转单播！

### 2. macOS（Homebrew 一键安装）

```bash
brew install CoxxA/tap/iptv-bridge
sudo iptv-bridge run -c /opt/homebrew/etc/iptv-bridge/config.yaml
# 配置完成后一键安装 launchd 开机自启 + newsyslog 日志轮转
sudo iptv-bridge service install -c /opt/homebrew/etc/iptv-bridge/config.yaml
```

### 3. Linux 二进制一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/CoxxA/iptv-bridge/main/scripts/install.sh | sudo sh
sudo iptv-bridge extract -i eth0 --write /etc/iptv-bridge/config.yaml
sudo iptv-bridge service install -c /etc/iptv-bridge/config.yaml
```

### 4. Windows（单网口 / 离线机顶盒提取器）

从 [Releases](https://github.com/CoxxA/iptv-bridge/releases) 下载 `iptv-bridge_*_windows_amd64.zip`：

```powershell
# 离线解析 Wireshark / 路由器抓包（免驱）
iptv-bridge.exe extract --pcap stb_boot.pcapng --write config.yaml
# 或安装 Npcap 后直连机顶盒实时提取
iptv-bridge.exe extract -i "以太网" --write config.yaml
```

---

## 六层解耦架构

```text
+-----------------------------------------------------------------------+
|  Control Plane (Decoupled): Built-in Web UI | External UI | CLI | HA  |
|  HTTP REST + SSE (/api/v1/*) · Bearer Secret · CORS · OpenAPI 3.0     |
+-----------------------------------+-----------------------------------+
                                    |
+-----------------------------------v-----------------------------------+
|  Core Engine: State Machine · IGMPv2 Sync · Traffic Stats · Hooks     |
+-------------+----------------------------+----------------------------+
|  Dialer API |  PPPoE (PAP/CHAP/DPD)      |  IPoE (DHCPv4 + Opt 60/121)|
|  (Pluggable)|  Static / Bridge           |  Option60Encoder (raw/exec)|
+-------------+----------------------------+----------------------------+
|  Cloner API |  Single-NIC Live Spoofer   |  Pure-Go .pcap/.pcapng     |
+-------------+----------------------------+----------------------------+
|  OS HAL     |  Linux (AF_PACKET + iptv0) |  macOS (/dev/bpf + feth0)  |
|  (Build Tag)|  Policy Routing Table 100  |  Windows (Npcap Extract)   |
+-------------+----------------------------+----------------------------+
                                    |
                         Standard Virtual NIC
                       (iptv0 / feth0 · Zero Conflict)
                                    |
                        rtp2httpd / udpxy / VLC
```

---

## 运营商与平台兼容矩阵

| 平台 | 网关运行 (PPPoE/IPoE/IGMPv2) | 单网口实时克隆 | 离线 PCAP 解析 | 后台服务管理 |
| :--- | :---: | :---: | :---: | :---: |
| **Linux / Docker / NAS** (`amd64/arm64/armv7/mipsle`) | ✅ (`iptv0`) | ✅ | ✅ | ✅ (`systemd`) |
| **macOS** (`Apple Silicon & Intel Universal`) | ✅ (`feth0`) | ✅ | ✅ | ✅ (`launchd`) |
| **Windows** (`amd64/arm64`) | ⏸ 建议使用 Docker/Linux | ✅ (Npcap) | ✅ (免驱) | — |

常用地区配置预设已整理在 [`presets/`](./presets/)，欢迎提交 [运营商兼容性报告](https://github.com/CoxxA/iptv-bridge/issues/new?template=isp_compatibility.yml) 与 PR 共同完善全国兼容库！

> **边界说明**：本项目支持全国电信 / 联通 / 移动基于专网 **PPPoE / IPoE (Option 60) / Static / VLAN / IGMPv2** 的正规 IPTV 业务；部分运营商赠送的纯公网 OTT 盒子不走专网组播，不在本项目范围内。

---

## 常用 CLI 命令

```bash
iptv-bridge run -c config.yaml                 # 启动网关 + Web 控制台 (127.0.0.1:5141)
iptv-bridge run -c config.yaml --no-web        # 纯无头 API 模式（适合低配软路由）
iptv-bridge run -c config.yaml --external-ui ./my-ui  # 热加载第三方自定义 Web UI
sudo iptv-bridge extract -i eth0 --write config.yaml  # 单网口实时克隆机顶盒
iptv-bridge extract --pcap boot.pcapng --write config.yaml  # 离线 PCAP 提取
iptv-bridge doctor -c config.yaml --redact     # 一键隐私脱敏体检（安全贴入 Issue）
iptv-bridge status --api http://127.0.0.1:5141 # 查询运行状态、速率与活跃组播频道
```

---

## 延伸阅读与参与贡献

- 📘 [完整在线文档](https://coxxa.github.io/iptv-bridge/)（接线拓扑 · 单网口克隆 FAQ · `rtp2httpd` 联动 · 故障排查）
- 🔌 [OpenAPI 3.0 接口规范](./docs/openapi.yaml)（欢迎开发第三方 Web UI / Home Assistant 集成）
- 🤝 [贡献指南](./CONTRIBUTING.md) · [安全策略](./SECURITY.md) · [更新日志](./CHANGELOG.md)

## License

Released under the [MIT License](./LICENSE).
