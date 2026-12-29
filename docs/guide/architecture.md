# 六层解耦架构与 External Controller API

`iptv-bridge` 借鉴了 `mihomo` 与 `rtp2httpd` 的工程范式，在设计之初即确保 6 层边界彻底解耦：

1. **Core ⇄ Web UI / CLI / 第三方客户端（Mihomo 范式）**
   - 所有状态、日志、配置读写、机顶盒克隆与体检均通过版本化 REST + SSE API（`/api/v1/*`，见 [`docs/openapi.yaml`](https://github.com/CoxxA/iptv-bridge/blob/main/docs/openapi.yaml)）交互。
   - 支持 `api.secret` Bearer 鉴权、`CORS` 跨域与 `api.lan_only` 局域网保护。
   - 支持 `ui.external_dir` 运行时热替换社区第三方 Web UI，或使用 `go build -tags no_webui` 编译纯无头小体积二进制部署于软路由。
2. **Protocol Core ⇄ OS HAL (`internal/platform`)**
   - 物理帧收发 (`PacketTransport`)、虚拟网卡 (`VirtualNIC`)、路由隔离 (`ConfigureNetwork`) 与组播组监听 (`MulticastGroups`) 全部按 `//go:build darwin / linux / windows` 隔离。
3. **Engine ⇄ 认证协议 (`proto.Dialer` 注册表)**
   - 内置 `pppoe`、`ipoe`、`static` 三个完全独立的插件式拨号器，新增协议只需注册 `proto.Register(...)`。
4. **IPoE ⇄ 地区加密插件 (`ipoe.Option60Encoder` 注册表)**
   - 内置 `raw`（零知识字节原样重放，覆盖 ~90-95% 家庭）与 `exec`（调用外部脚本/程序动态生成 Option 60，支持极少数动态挑战加密省份）。
5. **L2/L3 网关 ⇄ L7 代理 (`rtp2httpd` / `udpxy`)**
   - 仅暴露标准虚拟网卡 `iptv0` / `feth0` 与 `hooks.on_up` / `hooks.on_down`，绝不把地区私有 EPG 爬虫耦合进核心。
6. **在线单网口 ⇄ 离线 PCAP (`extract`)**
   - 在线单网口诱捕与纯 Go `.pcap` / `.pcapng` 解析共享同一状态机 `extract.Cloner`。
