# 联动 rtp2httpd / udpxy（L2/L3 ⇄ L7 解耦）

`iptv-bridge` 专注于把运营商 IPTV 专网（PPPoE / IPoE / VLAN / IGMPv2）变成宿主机上一张**标准、独立、不污染公网的虚拟网卡**：
- **Linux / Docker / NAS**：虚拟网卡默认名为 `iptv0`
- **macOS**：虚拟网卡默认名为 `feth0`

因此它天然兼容任何标准组播转发器（无需魔改或耦合）：

## 搭配 `stackia/rtp2httpd`（强烈推荐）

### Linux / Docker
```bash
rtp2httpd --listen 0.0.0.0:5140 --upstream-interface iptv0
```

### macOS
```bash
rtp2httpd --listen 0.0.0.0:5140 --upstream-interface feth0
```

如果你希望在专网拨号/续约成功后自动通知或重载下游转发器，可在 `config.yaml` 中使用生命周期钩子：

```yaml
hooks:
  on_up:
    - "pkill -HUP rtp2httpd || true"
  on_down: []
```

## 搭配 `udpxy`

```bash
udpxy -p 4022 -m iptv0
```
