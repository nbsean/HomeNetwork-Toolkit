<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 故障排查

本页收录与网络环境相关、但 HomeNet 本身不会自动检测的常见问题（v1.2.0 起）。HomeNet 目前不提供这些项的自动探测，计划在 v1.2.1 之后的版本中再考虑。

## 1. 硬件加速与 TUN 模式冲突

**适用**：高通平台（IPQ 系列等）固件开启了 ECM / SFE / PPE 硬件加速，或者 OpenWrt 防火墙开启了流量卸载（`flow_offloading` / `flow_offloading_hw`），同时 OpenClash / Mihomo 使用 **TUN** 模式（含 Mix 模式中的 TUN 部分）。

**现象**：

- 部分设备时好时坏，另一部分设备正常；
- 健康检查反复在可用与不可用之间切换（策略组节点来回跳）；
- 连接卡住、下载中途停住，重启 OpenClash 后短暂恢复。

**原因**：硬件加速 / 流量卸载会让已建立的连接绕过内核的常规转发路径，TUN 模式依赖的路由与标记对这些连接不再生效，同一设备的不同连接可能一部分走代理、一部分绕过代理。

**建议**：

1. 使用 TUN 模式前，先关闭硬件加速（ECM / SFE / PPE）和 `flow_offloading`（LuCI：网络 → 防火墙 → 软件 / 硬件流量卸载），然后重启路由器；
2. 或者不使用 TUN，改用 **redir（TCP）+ tproxy（UDP）** 模式，这种模式与硬件加速的兼容性更好。

## 2. 插件 IPv6 开关与配置文件 `ipv6:` 不一致

**适用**：OpenClash 插件设置中的 IPv6 透明代理（UCI `ipv6_enable`）和 IPv6 DNS 解析（UCI `ipv6_dns`），与生成的 YAML 中的顶层 `ipv6:`（以及 `dns.ipv6:`）取值不一致。

**现象**：部分网站打开缓慢或间歇超时（先尝试 AAAA 失败再回落 IPv4），IPv6 流量绕过代理，或者 DNS 返回 AAAA 但连接走不通。

**建议**：让两边保持一致。使用 HomeNet v4 意图时，只改意图中的 `general.ipv6`：`true` 时 HomeNet 同时写入 `ipv6: true` 和 `ipv6_enable=1` / `ipv6_dns=1`，`false` 时三者都为关闭。不要在 OpenClash 插件页面单独改 IPv6 开关；手动改过的话，重新执行 `sync` / `apply` 让三者恢复一致。

## 3. 单条蜂窝上行下的流量放大

**适用**：路由器只有一条 4G / 5G 蜂窝上行（流量计费或带宽较小）。

**现象**：流量消耗明显高于实际使用，上行拥塞，健康检查超时增多。

**原因**：

- `tcp-concurrent: true` 会对同一目标的多个解析地址同时发起 TCP 连接，只保留最快的一条，其余连接的握手流量被浪费；
- 让路由器自身流量也经过代理（OpenClash 的路由器本机代理，`router_self_proxy`）时，路由器的更新检查、订阅下载、NTP 等流量也会再走一次代理出口，在同一条上行上叠加。

**建议**：蜂窝单上行时保持 `tcp-concurrent: false`（HomeNet 生成的配置默认就是 `false`），并关闭路由器本机代理；需要时可以在意图中调大 `general.health_interval_s`，减少健康检查流量。

---

本文档以 GPL-3.0-or-later 授权发布。
