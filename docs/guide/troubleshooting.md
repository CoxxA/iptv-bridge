# 故障排查与隐私脱敏体检

## 一键生成脱敏体检报告

在提交 GitHub Issue 前，请先运行内置体检命令（自动将你的 MAC、账号、密码和 Option 60 令牌脱敏）：

```bash
iptv-bridge doctor -c config.yaml --redact
```

或者在 Web 控制台「日志与体检」页面点击「复制脱敏报告」。

## 常见问题

### 1. macOS 拨号几毫秒后收到 `PADT` 断线？
- 原因：宿主机物理网卡的 MAC 与机顶盒 MAC 相同，导致 macOS 内核 `PPPoE.kext` 抢答了运营商的 PADS/LCP 包。
- 解决：`iptv-bridge` 默认通过 `host_mac: auto` 自动把物理网卡 MAC 末字节偏移 `+1`，并在用户态提前缓冲 PADS 前 0.7ms 到达的早到 LCP 报文，彻底根除此问题。

### 2. IPoE 拨号拿到 IP，但回看/点播或组播不通？
- 请确认 `routing.accept_dhcp_routes: true` 已开启，日志中会显示从运营商 DHCP ACK Option 121 / Option 249 自动注入的静态路由。
- 若使用 `rtp2httpd`，确保 `--upstream-interface` 指定为 `iptv0`（Linux）或 `feth0`（macOS）。

### 3. 容器内报 `operation not permitted` 或 `/dev/net/tun` 不存在？
- 请检查 `docker-compose.yml` 已配置 `network_mode: host`、`cap_add: [NET_ADMIN, NET_RAW]` 以及 `devices: [/dev/net/tun:/dev/net/tun]`。
