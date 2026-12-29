# 30 秒快速开始

## 方式一：Docker Compose（Linux / 群晖 / 飞牛 / 威联通 / PVE 推荐）

新建 `docker-compose.yml`：

```yaml
services:
  iptv-bridge:
    image: ghcr.io/coxxa/iptv-bridge:latest
    container_name: iptv-bridge
    restart: unless-stopped
    network_mode: host
    cap_add: [NET_ADMIN, NET_RAW]
    devices: [/dev/net/tun:/dev/net/tun]
    volumes:
      - ./config:/config
    command: ["run", "-c", "/config/config.yaml", "--listen", "0.0.0.0:5141"]

  rtp2httpd:
    image: ghcr.io/stackia/rtp2httpd:latest
    container_name: rtp2httpd
    restart: unless-stopped
    network_mode: host
    depends_on: [iptv-bridge]
    command: ["--listen", "0.0.0.0:5140", "--upstream-interface", "iptv0"]
```

启动后访问 `http://<宿主机IP>:5141` 即可打开向导式 Web 控制台：

```bash
docker compose up -d
```

## 方式二：macOS（Homebrew 一键安装）

```bash
brew install CoxxA/tap/iptv-bridge
sudo iptv-bridge run -c /opt/homebrew/etc/iptv-bridge/config.yaml
```

打开浏览器访问 `http://127.0.0.1:5141` 完成机顶盒克隆与配置后，可一键注册开机自启守护进程（内置 `newsyslog` 日志轮转）：

```bash
sudo iptv-bridge service install -c /opt/homebrew/etc/iptv-bridge/config.yaml
```

## 方式三：Linux 一键安装脚本

```bash
curl -fsSL https://raw.githubusercontent.com/CoxxA/iptv-bridge/main/scripts/install.sh | sudo sh
sudo iptv-bridge extract -i eth0 --write /etc/iptv-bridge/config.yaml
sudo iptv-bridge service install -c /etc/iptv-bridge/config.yaml
```

## 方式四：Windows（机顶盒凭证提取器）

Windows 平台提供零 CGO 便携版 `.exe`：
- 离线模式（免安装任何驱动）：`iptv-bridge.exe extract --pcap capture.pcapng --write config.yaml`
- 实时克隆（安装 [Npcap](https://npcap.com/) 后）：`iptv-bridge.exe extract -i "网卡名" --write config.yaml`

提取生成的 `config.yaml` 可直接复制到 NAS / Linux / Docker / macOS 网关中运行。
