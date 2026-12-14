<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 故障排查

先按现象定位问题，再决定是否需要改动网络设置。

- [配置应用失败或回滚后仍然无法联网](#apply-recovery)
- [硬件加速与 TUN 模式冲突](#tun-offload)（部分设备断流、测速来回跳）
- [IPv6 开关与配置文件不一致](#ipv6-settings)（网站打开慢或间歇超时）
- [单条蜂窝上行下的流量放大](#mobile-traffic)（4G/5G 流量消耗异常）

::: tip 先跑一次只读体检
遇到问题时，建议先在控制台点击 **「展开安全审计明细」** 或在 SSH 执行 `homenet doctor`，可自动定位内存、端口、DNS、节点与规则集异常。
:::

<a id="apply-recovery"></a>

## 配置应用失败或回滚后仍然无法联网

1. 先保存失败阶段和错误码。只分享脱敏后的信息，隐藏订阅、节点地址、密钥和令牌。
2. 区分「热重载请求失败」与「加载后检查失败」。前者先核对 OpenClash 和控制器是否就绪，后者检查规则集是否加载、订阅是否可用，以及相关策略组是否有可用节点。
3. 即使已恢复上一版配置，部分旧连接仍可能需要重新建立。请在「网络诊断」核对受影响的业务组、实际出口和 DNS，再用新的连接重试。若组内设置了断联拒绝，先核对前置和落地池，避免为了恢复访问而意外改变出口。
4. 若看到 `E_RECOVERY_REQUIRED`，请按[保存中断后的恢复](./homenet-web.md#save-recovery)处理。它涉及本地配置文件，与 OpenClash 运行配置回滚分开处理。

<a id="tun-offload"></a>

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

<a id="ipv6-settings"></a>

## 2. 插件 IPv6 开关与配置文件 `ipv6:` 不一致

**适用**：OpenClash 插件设置中的 IPv6 透明代理（UCI `ipv6_enable`）和 IPv6 DNS 解析（UCI `ipv6_dns`），与生成的 YAML 中的顶层 `ipv6:`（以及 `dns.ipv6:`）取值不一致。

**现象**：部分网站打开缓慢或间歇超时（先尝试 AAAA 失败再回落 IPv4），IPv6 流量绕过代理，或者 DNS 返回 AAAA 但连接走不通。

**建议**：让两边保持一致。

- 使用 HomeNet v4 意图时，只需在控制台或意图中修改 `general.ipv6`：
  - 设为 `true` 时，HomeNet 会同时写入 `ipv6: true` 与 `ipv6_enable=1` / `ipv6_dns=1`；
  - 设为 `false` 时，三者一并关闭。
- **不要**在 OpenClash 插件页面单独改 IPv6 开关；若之前手动改过，重新执行 `sync` / `apply` 即可恢复一致。

<a id="mobile-traffic"></a>

## 3. 单条蜂窝上行下的流量放大

**适用**：路由器只有一条 4G / 5G 蜂窝上行（流量计费或带宽较小）。

**现象**：流量消耗明显高于实际使用，上行拥塞，健康检查超时增多。

**原因**：

- `tcp-concurrent: true` 会对同一目标的多个解析地址同时发起 TCP 连接，只保留最快的一条，其余连接的握手流量被浪费；
- 让路由器自身流量也经过代理（OpenClash 的路由器本机代理，`router_self_proxy`）时，路由器的更新检查、订阅下载、NTP 等流量也会再走一次代理出口，在同一条上行上叠加。

**建议**：蜂窝单上行时保持 `tcp-concurrent: false`（HomeNet 生成的配置默认就是 `false`），并关闭路由器本机代理；需要时可以在意图中调大 `general.health_interval_s`，减少健康检查流量。

---

本文档以 GPL-3.0-or-later 授权发布。
