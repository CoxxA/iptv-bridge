---
layout: home

hero:
  name: iptv-bridge
  text: 通用跨平台 IPTV 专网接入网关
  tagline: 纯 Go 零依赖 · 单网口零知识克隆机顶盒 · PPPoE / IPoE Option 60 / VLAN / IGMPv2 · 完美搭配 rtp2httpd
  image:
    src: /logo.svg
    alt: iptv-bridge
  actions:
    - theme: brand
      text: 30 秒快速开始
      link: /guide/quick-start
    - theme: alt
      text: 机顶盒一键克隆
      link: /guide/cloning
    - theme: alt
      text: GitHub 仓库
      link: https://github.com/CoxxA/iptv-bridge

features:
  - title: 单网口零知识克隆
    details: 无需双网口！直连机顶盒或导入 .pcap/.pcapng，5 秒自动提取 PPPoE 账号密码、IPoE DHCP Option 60/12/55/61/125、Option 121/249 静态路由与 802.1Q VLAN ID。
  - title: 零冲突隔离虚拟网卡
    details: Linux/Docker/NAS 创建 iptv0 策略路由表，macOS 创建 feth0 隔离接口，绝不劫持宿主机默认公网网关，即刻交给 rtp2httpd / udpxy 使用。
  - title: 六层解耦（Mihomo 范式）
    details: 前后端通过 OpenAPI v1 REST + SSE 彻底解耦，支持外部 Web UI 热替换、-tags no_webui 无头裁剪、可插拔认证拨号器与地区 Option 60 编码插件。
  - title: 纯 Go 全平台分发
    details: CGO_ENABLED=0 单二进制覆盖 macOS (Universal)、Linux (amd64/arm64/armv7/mipsle)、Docker 多架构及 Windows 机顶盒提取器。
---
