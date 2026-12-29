# 全国运营商 IPTV 兼容矩阵

> 欢迎通过 [运营商兼容性报告 Issue](https://github.com/CoxxA/iptv-bridge/issues/new?template=isp_compatibility.yml) 提交你所在省份/城市的测试结果并完善预设模板！

| 地区 / 运营商 | 常见接入协议 | 常见 VLAN | 预设模板 | 状态 |
| :--- | :--- | :--- | :--- | :--- |
| 广东电信 | PPPoE (PAP/CHAP + 防早到 LCP 缓冲) | 0（光猫透传）或 45 | `presets/guangdong-telecom.yaml` | ✅ 已验证 |
| 上海电信 | IPoE (DHCP Option 60 + Option 121/249 路由) | 85 / 0 | `presets/shanghai-telecom-ipoe.yaml` | 🧪 支持中 |
| 四川电信 | IPoE (DHCP Option 60 + IGMPv2) | 43 / 0 | `presets/sichuan-telecom-ipoe.yaml` | 🧪 支持中 |
| 浙江电信 | PPPoE / IPoE | 43 / 0 | `presets/zhejiang-telecom.yaml` | 🧪 支持中 |
| 北京联通 | IPoE (DHCP Option 60) | 3964 / 0 | `presets/beijing-unicom.yaml` | 🧪 支持中 |
| 通用单线复用 | PPPoE / IPoE + 802.1Q VLAN | 1..4094 | `presets/generic-vlan-pppoe.yaml` | ✅ 已验证 |

## 能力边界说明

- **完全支持**：全国电信 / 联通 / 移动基于专网 **PPPoE**、**IPoE (DHCPv4 Option 60)**、**Static/Bridge**、**802.1Q VLAN** 与 **IGMPv2 组播 / RTSP 单播回看** 的正规 IPTV 专网业务。
- **不在范围内**：部分移动宽带赠送的纯公网 **OTT 盒子**（走普通互联网 HTTPS/DRM 应用，无运营商专网组播流）。
