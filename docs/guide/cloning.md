# 零知识机顶盒克隆原理与 FAQ

## 1. 它会克隆哪些信息？

`iptv-bridge extract` 专注克隆运营商 L2/L3 专网准入身份，一次操作即可永久保存：

| 协议类型 | 自动提取内容 |
| :--- | :--- |
| **PPPoE** | 机顶盒 MAC、802.1Q VLAN ID、PAP 明文账号与密码、推荐宿主机偏移 MAC |
| **IPoE (DHCPv4)** | 机顶盒 MAC、802.1Q VLAN ID、原始字节级 Option 60（自动兼容 ASCII 与二进制加密令牌）、Option 12 Hostname、Option 55 参数列表、Option 61 Client-ID、Option 125 等扩展选项、Option 121 / 249 静态路由 |

## 2. 克隆只需做一次吗？频道新增会自动更新吗？

- **认证克隆只需要做一次**（除非你更换了运营商、重置了宽带账号或更换了全新机顶盒）。
- `iptv-bridge` 只负责打通专网与组播（L2/L3 接入层），**不会把频道列表写死在程序里**。
- 运营商未来新增任何 4K/高清组播频道时，只要你的播放器（如 APTV、TiviMate）更新了 M3U 播放列表（或配合 `IPTV-API` 等工具自动订阅），点击播放瞬间 `iptv-bridge` 会自动向运营商发送新的 IGMPv2 Join 报文拉取组播流，**无需重新克隆机顶盒**。

## 3. 离线 `.pcap` / `.pcapng` 提取

如果你已经在 OpenWrt 路由器用 `tcpdump` 或在 Windows 用 Wireshark 抓了机顶盒开机的包：

```bash
iptv-bridge extract --pcap stb_boot.pcapng --write config.yaml
```

或者直接把 `.pcapng` 文件拖入 Web 控制台的「机顶盒一键克隆」页面即可完成解析。
