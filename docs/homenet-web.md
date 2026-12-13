<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 独立控制台 `homenet-web`（Route A）

v1.3 起，HomeNet 的完整控制台由独立软件包 `homenet-web` 提供：一个只监听 LAN 地址的专用 uhttpd 实例，提供离线单页应用，并把同源的 `/ubus` JSON-RPC 请求转给 rpcd。它不依赖 LuCI，也不改动路由器现有的 uhttpd（LuCI）配置。

*English summary: `homenet-web` starts a dedicated uhttpd instance bound only to the LAN IPv4 address (plus one optional ULA/global IPv6) on port 8090 by default. It serves the offline SPA from `/usr/share/homenet/www` and proxies same-origin `/ubus` to rpcd. Without a LAN IPv4 address it does not start (fail-closed). It never binds a wildcard or WAN address, never uses `-a` (ACL bypass) or `-X` (CGI), and never touches `/etc/config/uhttpd` or the firewall.*

## 安装

```sh
opkg install homenet_*.ipk                    # 后端（已安装可跳过）
opkg install homenet-web_*_all.ipk
```

依赖：`uhttpd`、`uhttpd-mod-ubus`、`rpcd`、`homenet (>= 4.0.0)`。安装脚本会重载 rpcd（加载新的 ACL）、启用并启动服务。浏览器打开 `http://<路由器 LAN 地址>:8090/`，用路由器账户登录（默认用户名 `root`，可修改）。

## 端口与 UCI

配置文件 `/etc/config/homenet_web`（升级时保留）：

```
config homenet_web 'main'
	option enabled '1'
	option port '8090'
```

- `enabled`：`1` 启动，`0` 不启动。
- `port`：十进制 1024–65535，且不能是 80、443、9090（分别留给 LuCI 与常见控制面板）；不合法时记录原因并**不启动**。

修改后执行 `uci commit homenet_web`，procd 会按 `service_triggers` 自动重载；也可以手动 `/etc/init.d/homenet-web restart`。

## 只监听 LAN、默认拒绝

启动时脚本通过 `ubus call network.interface.lan status` 读取 LAN 地址：

| 情况 | 行为 |
|---|---|
| 有 LAN IPv4 | 监听 `<LAN IPv4>:<端口>` |
| 另有 ULA（`fd00::/8`）或全局 IPv6 | 额外监听 `[<IPv6>]:<端口>`（优先 ULA；链路本地 `fe80::/10` 一律忽略） |
| 没有 LAN IPv4（接口不存在、未启动或只有 IPv6） | 记录日志并**不启动** |

实际命令：

```
uhttpd -f -h /usr/share/homenet/www -u /ubus -D -S -R -n 3 -p <LAN4>:<端口> [-p [<LAN6>]:<端口>]
```

- 永不监听 `0.0.0.0`、`[::]` 或 WAN 地址；
- 永不使用 `-a`（跳过 ubus ACL）或 `-X`（CGI）；
- 不修改 `/etc/config/uhttpd`，不修改防火墙。LAN 侧默认放行，WAN 侧不监听，无需额外规则。

LAN 接口重新启动（`ifup lan`，例如地址变化）时，`/etc/hotplug.d/iface/90-homenet-web` 会重启已启用的服务，以重新解析监听地址。日志：`logread -e homenet-web`。

## 权限（rpcd ACL）

`/usr/share/rpcd/acl.d/homenet-web.json` 定义三个组，方法划分与 `luci-app-homenet` 相同，另加 `session.access` / `session.destroy`（测试 `homenet-web/tests/test_homenet_web_pkg.py` 逐项比对）：

| 组 | 方法（共 32 个，以 `contracts/acl-groups.json` 为准） |
|---|---|
| `homenet-web`（只读，12） | `status`、`snapshots`、`task_status`、`intent_get`、`secret_list`、`audit_v4`、`render_report`、`nezha_status`、`web_config`、`adopt_preview`、`sub_status`、`service_rules`；以及 `session.access`、`session.destroy`（判断会话是否仍然有效、退出登录） |
| `homenet-web-diag`（4） | `task_start_probe`、`task_start_nezha_pull`、`task_start_data_refresh`、`task_start_sub_update` |
| `homenet-web-admin`（16） | `task_start_sync`、`task_start_apply`、`task_start_rollback`、`intent_set`、`secret_set`、`secret_delete`、`inbound_rotate`、`inbound_export`、`inbound_network`、`nezha_import`、`task_start_acme_renew`、`web_config_set`、`task_start_adopt`、`task_start_adopt_restore`、`task_start_vps_discover`、`task_start_vps_nodes` |

`session.login` 不需要 ACL（rpcd 对匿名会话开放）。

**root**：OpenWrt 默认的 `/etc/config/rpcd` 中 root 登录项带有 `list read '*'` 与 `list write '*'`，因此 root 自动拥有全部三个组。

**非 root 账户**：在 `/etc/config/rpcd` 中新增登录项，只列出需要的组，例如只读加诊断：

```
config login
	option username 'viewer'
	option password '$p$viewer'
	list read 'homenet-web'
	list read 'homenet-web-diag'
	list write 'homenet-web-diag'
```

（`$p$viewer` 表示使用系统用户 `viewer` 的密码。）需要修改配置时再加 `list write 'homenet-web-admin'` 与 `list read 'homenet-web-admin'`。修改后执行 `/etc/init.d/rpcd reload`。会话仍有效但缺少权限时，控制台显示「当前账号无权执行此操作」，不会要求重新登录。

## 会话与前端约束

- **会话与令牌**：登录得到的 `ubus_rpc_session` 只保存在页面内存（闭包变量）中，刷新或关闭页面即失效；不使用 `localStorage` / `sessionStorage` / Cookie，也不写入 URL；退出登录调用 `session.destroy`。
- **会话过期与重试**：显式操作遇到会话过期（rpcd `-32002` 且会话已失效）时弹出重新登录框，登录后**只重试一次**原请求。
- **订阅状态后台轮询**：打开「线路与分流」时每 45 秒静默刷新一次订阅状态：
  - 后台刷新遇到会话过期不弹登录框，等下次显式操作时再提示；
  - 超过 4 分钟无键鼠、触控或切页操作即暂停刷新，保留 rpcd 的 5 分钟空闲超时；回到页面后立即补刷一次；
  - 连续两次读取失败时保留上次数字并提示「当前显示的是 HH:MM 读取的状态」，下次读通后自动消失。
- **零外部请求与契约判定**：页面无任何外链请求；`www/` 只含真实 `/ubus` 传输（测试桩在 `homenet-web/tests/`，打包脚本发现即拒绝）。功能显隐按后端 `contract_max >= 4` 与 `capabilities` 判定，详见 [contracts/](https://github.com/nbsean/HomeNetwork-Toolkit/blob/main/contracts/README.md)。
- **任务条与草稿保护（v2.4.1 起）**：
  - 任务执行中显示流动进度条与已耗时（不猜假百分比），关键结论（云防火墙端口、CDN 警告、升级汇总与失败节点）常驻任务条直至手动关闭；
  - 任何刷新仅在草稿未被编辑时同步最新配置，避免覆盖未保存修改或误删刚导入/删除的节点。
- **界面布局（v2.4.2 起）**：
  - 「线路与分流」：常规设置、全局网络预设与自定义规则集收入「更多设置」（有未生效修改或预检命中时自动展开），自建节点列表收入「自建节点」。点击出口策略卡片可以编辑落地池和断联方式。订阅详情与删除操作在每行的「•••」菜单中，手机上的主题、语言和退出选项在「偏好设置」中；
  - 「维护与同步」：以「节点管理与同步」置顶（顶部带「面板设置」快捷入口），低频维护项收入原生 `<details>` 分组（展开状态仅存内存），未配置面板时面板卡片置顶。退出登录会清空本次会话的全部页面状态。
- **证书状态推导**：不设单独后端方法，由 `capabilities.acme`、导出中的自有域名与最近一次 `task_start_acme_renew` 结果推导。

## Route A 与 Route B

- **Route A（本包）**：浏览器 → 专用 uhttpd（LAN）→ `/ubus` → rpcd → `homenet`。路由器上不增加任何 Go HTTP 代码。
- **Route B（见下方 `homenet-serve`）**：独立 HTTP 接口（内存中的 Bearer 令牌 + `fetch`/SSE 流式任务事件）。前端的 `apiClient`（`login` / `logout` / `call` / `subscribeTask`）与传输无关，启动时自动探测并切换传输层，页面不变；仍不使用浏览器存储或 Cookie。

## 独立服务模式 `homenet-serve`（Route B）

v1.4 起提供一个可选的独立服务程序 `homenet-serve`：不经过 uhttpd 与 rpcd，直接提供同一套控制台页面，并把每个调用转给 `homenet __rpcd call <方法>`（与 rpcd 使用的同一条契约路径），因此路由器上的 `homenet` 程序本身不含任何 HTTP 代码。它**不在任何 IPK 中**，以单独的二进制随 Release 发布，适合在路由器上临时启用，或在开发机上对接测试数据。

*English summary: `homenet-serve` is an optional standalone binary (not packaged in any IPK). It serves the same console and forwards each call to `homenet __rpcd call <method>`. REST: `POST /api/v1/call/<method>` (only the 31 contract methods in `contracts/acl-groups.json`), task progress as SSE at `GET /api/v1/tasks/<id>/events`, `GET /api/v1/health` without auth. One in-memory Bearer token (generated per run and printed once to stderr, or `HOMENET_SERVE_TOKEN`), constant-time comparison, never logged. Default bind `127.0.0.1:8091`; a non-loopback address needs `--allow-remote`. No RBAC, no TLS/ACME, no database.*

```sh
homenet-serve --homenet /usr/bin/homenet --www /usr/share/homenet/www          # 默认 127.0.0.1:8091
# 启动时在标准错误输出一次访问令牌；浏览器打开页面后，在登录框输入该令牌
ssh -L 8091:127.0.0.1:8091 root@<路由器>                                      # 推荐：经 SSH 隧道访问
```

- 只监听回环地址；绑定其它地址必须显式加 `--allow-remote`，且请求为明文 HTTP，只应在可信网络内使用。
- 令牌：每次启动随机生成 32 字节（64 位十六进制），只保存在进程内存，只在启动时输出到标准错误一次；也可用环境变量 `HOMENET_SERVE_TOKEN`（至少 32 个字符）指定。浏览器端只保存在页面内存中，不写入存储、Cookie 或 URL。
- 接口：`POST /api/v1/call/<方法>`（只接受 `contracts/acl-groups.json` 中的 32 个方法，请求体为参数 JSON，最大 64 KiB），`GET /api/v1/tasks/<task_id>/events`（SSE，任务结束或客户端断开即关闭，最多 8 路），`GET /api/v1/health`（无需令牌）。未认证返回 401 `E_AUTH`。
- 控制台页面在启动时探测 `api/v1/health`：由 `homenet-serve` 提供时使用令牌登录与 REST/SSE；由 uhttpd 提供时照旧使用 `/ubus`。
- 不做的事（按设计）：没有多用户与权限分级、没有 TLS 证书申请、没有数据库；需要这些能力时请使用 Route A。

<a id="service-routing"></a>

## 按服务选择出口

在「线路与分流」中，编辑 **AI 专用**、**高质量 IP** 或一个 **自建落地池**。服务目录来自 MetaCubeX/meta-rules-dat。打开目录不会加载全部规则文件，最终配置只引用所需的规则集。旧版后端没有声明服务能力时，控制台隐藏相应入口。

1. 在「适用服务」勾选单项，或勾选常用分类标题选择该行全部服务。「更多服务」可按分类筛选或搜索。精简模式不启用 YouTube、Netflix 和 Spotify 的独立规则。
2. 核对弹窗底部的变动。例如把 Google 分给新池时，如果 YouTube 已有独立出口，默认保留该例外。选择「一并接管」才会一起转移。接管检查失败时可以重试，原配置不会因此被覆盖。
3. 保存到草稿，保存配置后执行同步。检查预览再生效。要撤销某项覆盖，在「服务分流」中将该项改回「跟随默认」，再保存、同步和生效。
4. 「刷新状态」读取控制器报告的更新时间，不会强制下载规则。规则由父级覆盖时可查看父级状态。控制器不可用时，不能据此判断规则已失效。

### 外部回连快速配置

管理员在「外部回连 → 快速配置」读取本机已启用的网络接口。IPv4 和 IPv6 显示候选地址，不保证外部可达。已有 OpenWrt DDNS 服务启用时可选同一地址族的主机名，工具不会修改 DNS 记录。使用 IPv6 时外部设备也需有 IPv6 连通性。通配监听地址 `::` 可能也接收 IPv4，请确认两种地址族的访问范围。此功能不会修改防火墙，也不查询外部 IP 服务。

- 选择直连地址或已有 VPN 地址，再选回连用途。快速配置使用 Shadowsocks 2022。端口仅根据本机占用和草稿建议，最终以完整预检为准。选择「保存到草稿」会与手动添加一样将访问地址和新凭据写入凭据库，监听配置仍需检查并生效。
- 无公网时可使用已经取得私有地址的 VPN 接口（常见前缀 wg、tailscale、zt、tun）。未登记的地址需勾选同意增加对应单机直连规则。不会自动建立隧道、安装组件或扩大内网白名单。删除已生效的入口不会自动删除已登记的隧道。自定义接口名或不支持的环境可使用手动添加。
- 启用并生效后使用「导出 / 扫码」。在另一台设备上连接入口，保持实际传输，再点「验证连接」。工具只检查当前控制器中匹配该入口且有回传字节的连接，公网模式还要求来源为公网候选地址。未观察到连接不能证明端口关闭，同网 IPv6 客户端也可能使用全局地址。请用独立外网做最终验证。
- `inbound_network` 属于管理员组。无参数时返回地址候选、VPN 登记状态、可用端口建议与 DDNS 主机名。传入 `listener_id` 时仅返回控制器是否可用和是否存在匹配流量。请同步更新后端、Web 和 LuCI 权限文件。旧后端仍可手动添加。

### 原生 WireGuard

在路由器的 WireGuard 服务端（例如 GL 管理后台）为手机或电脑创建单独的对端，下载该设备的客户端配置。通过可信网络打开「外部回连 → 原生 WireGuard」，选择客户端 `.conf`。勿使用服务端配置。不要同时在多台设备上使用同一个对端。HomeNet 只读取当前活动接口的公钥用于比对，不创建服务端、不开放端口、不修改现有对端。公钥匹配不代表网络可达或客户端已被服务端授权。

选择全局、智能或按需回家，并选择断开后的处理方式。下载的完整 YAML 使用 Mihomo 内置 WireGuard 出站，无需再运行一层 SS2022。原生 WG 不会自动穿透 NAT。客户端文件不会上传，导出文件和剪贴板仍包含客户端私钥，请妥善保管。

- 仅接受最多 16 KiB 的单接口、单对端标准客户端配置。需要 IPv4 隧道地址、服务端公钥、客户端私钥、有效 Endpoint 和包含 `0.0.0.0/0` 的 AllowedIPs。支持可选 IPv6 地址及 `::/0`、预共享密钥、IP 形式的 DNS、MTU 和 PersistentKeepalive。不会把只授权部分网段的配置扩成默认路由，也不会执行配置中的脚本。
- 未接管的接口仍由原生 WG 防火墙区域管理，不继承回连监听器的隔离规则。专用 IPv4 接口可按下文启用接管。
- 与「快速配置 → 已有 VPN」不同，后者仍通过现有隧道访问 SS2022 入口。如需原有监听器的完整隔离与分流，可继续使用该方式。

### 专用接口接管（可选 homenet-access）

本地开发版首先支持专用 WireGuard 接口。普通回连、已有 VPN 监听和原生 WG 文件导出不要求安装接管包。安装本身不授权接口，不创建 WG 对端，也不自动开放公网端口。只在明确启用后改动指定接口相关的防火墙规则。安装配套版本的核心、Web 与接管包后，管理员可通过 Web 向导或命令行接管现有专用接口。原有客户端导出流程保持不变。

#### 环境与边界

- 需要 OpenClash TUN + Fake-IP、wireguard-tools、ip-full 和 fw3 或 fw4 对应工具。fw3 需要 iptables-save 和支持测试及不清空原表的 iptables-restore。接管包不依赖 Python。OpenClash 自身的依赖保持不变。
- 仅在有独立管理通道时使用。每个专用接口先放入拒绝入站和转发的独立区域，禁止对端互访。防火墙重载或程序故障期间需要基础区域继续隔离。不要使用 LAN 区域、共享接口、站点互联或 IPv6 隧道。fw4 需要自动加载 chain-pre 目录。
- 每个接口需要一个私有 IPv4 网关。路由器侧每个对端仅允许一个唯一的私网 /32，接口间也不得复用地址或服务器身份。最多 16 个接口，每个 1 至 32 个对端。实际负载请按设备资源评估。
- 若曾手动使用实验版 Python 接管，请先在原环境撤销并停止旧守护服务。不要同时启动两套接管。旧授权不会自动导入。
- 命令行导入文件只列出获得家庭内网权限的客户端。客户端身份绑定由本机读取公钥摘要完成。未列出的客户端仍可使用公网分流，但没有相应的内网授权。设备身份变化后应立即停用旧对端并重新核验。已建立的会话可能持续，撤权后需重新连接检查。
- 接管授权和普通监听器的内网白名单独立。更改其中之一不会修改另一方。只编辑 JSON 或保存 Web 草稿不会改变已生效的接管策略。命令行 enable 会替换整个接口的授权，Web 应用授权只提交选中的设备。不要直接重新导入过期的授权文件。更改家庭分流依旧使用原有的预检和应用流程。

#### 安装与授权

在仓库根目录使用 Linux 构建工具及项目 Go 依赖，执行 `sh packaging/homenet-access/build-ipk.sh x86_64 ./out`。ARM64 可选 `aarch64_cortex-a53`、`aarch64_cortex-a53_neon-vfpv4` 或 `aarch64_generic`。在路由器上核对架构和摘要后，用 opkg 安装对应的本地 IPK。升级同样使用 opkg 安装更高版本。升级时请保持独立管理通道，完成后检查服务及实际权限。

**使用向导**。打开「外部回连 → 原生 WireGuard → 接口接管」，选择已经在 OpenWrt 中配置好的专用接口。向导检查独立防火墙区域、LAN 接口、WG 对端、OpenClash 路由和系统工具。预检只生成方案。检查预览中的接口、区域、对端数量和规则总数，确认可以从独立管理通道访问路由器后点击「确认接管」。首次接管默认仅上网，并启用自动恢复。向导不安装 VPN，不创建对端，不自动修改 UCI 防火墙区域。

自动预检仅支持能明确识别的默认 LAN 和独立区域。如果自定义网络、复杂防火墙或区域命名无法识别，预检将拒绝启用。不要为通过预检而降低隔离要求。重新进入相同向导，选择已接管接口可撤销接管，撤销前请确保独立区域仍有效。撤销会删除此接口的名称、授权及受管规则，保留系统 WG 接口和密钥。

**命令行方式**。以下示例允许一个对端访问一台 NAS。将接口和地址替换为实际值。使用空对象 `{}` 表示不授予任何内网访问权。不要在文件中存放密钥。

```sh
umask 077
echo '{"10.70.0.2":["192.168.50.10/32"]}' > /root/wg-access.json
homenet-access plan wg_home br-lan /root/wg-access.json
homenet-access enable wg_home br-lan /root/wg-access.json
/etc/init.d/homenet-access enable
/etc/init.d/homenet-access start
homenet-access check
```

- plan 不改网络。enable 汇总已生效的其他接口，先核验授权、设备和 TUN 路由，再批量提交并检查内容与位置。配置保存在 `/etc/homenet/access.json`。接口变更失败时尝试恢复上次提交的配置。若提示 recovery required，请保持隔离并通过独立管理通道排查。
- restore 仅按已提交的接管策略恢复。procd 响应网络、防火墙及 OpenClash 变更，另有低频复核。启动期间缺少必要条件时，受影响接口应保持隔离。fw4 使用整批事务和启动兜底，fw3 分表提交，无法保证跨表原子性。
- 网关状态校验通过后，Web 才显示已接管。通过浏览器本地读取客户端文件，导出只使用对应授权。普通 TCP/UDP 53 转给内核 DNS，禁止直接访问管理口及内核 DNS 端口。验证范围为 IP 访问控制与普通 DNS，不涵盖加密 DNS、域名重绑定或应用层二次代理。
- 已知 WG 公网端点只为匹配的本地 UDP 端口、远端地址和端口创建直连例外。启用后外部观察到的来源地址可能变化，请同步核对对端的限定放行策略。

#### 设备授权

使用配套版本的核心程序和 Web，以管理员登录「外部回连 → 原生 WireGuard → 设备授权」。只有已接管且核验通过的接口才提供此入口。选择设备后可设置最多 24 个字符的名称，支持中英文字母、数字、空格、括号、点、下划线和短横线。名称绑定当前对端身份，仅用作管理备注，不会写入导出密钥。勾选固定内网设备可添加对应的 /32，也可逐行填写允许访问的私有 IPv4 网段。只授权一台 NAS 时可填其地址加 /32。清空后点「撤销内网权限」会保留该设备的公网分流能力。修改后重新导出设备配置，避免旧的客户端路由仍指向已经撤销的目标。

设备勾选只列出当前 LAN 中地址唯一的静态 DHCP 绑定，最多 64 项。新版配套组件会同时记录勾选地址的绑定摘要。地址、绑定或所在网段发生变化，下一次复核会暂停不匹配的授权。复核由配置重载事件触发，并有低频定期检查。绑定恢复后一致的授权可以恢复。该检查依据路由器登记的信息，无法验证实际在线设备的硬件身份。请在重新分配地址前先撤权。旧版本已保存的授权和手动填写的网段仍按地址处理，需要通过新版勾选并提交才能绑定。不能用手动大网段覆盖已勾选的设备。已删除或更换身份的客户端可在接口接管中确认清理失效授权。

点击「连接诊断」可查看最近一次 WG 握手距今多久、TCP 与 UDP DNS 监听、接管与隔离规则核验，以及当前有回包连接的出口类别。出口根据本机控制器的实时状态判断，仅显示直连、策略节点、混合、空闲或未知。已有连接不一定仍有活动。没有可识别回包时不会推断设备断网。界面不提供公网出口 IP、访问目标、具体代理名称或密钥。DNS 监听和规则核验不能证明所有客户端应用都使用了家庭 DNS。

提交立即生效，无需另行应用整个家庭配置。后端再次核对设备身份和版本，设备变化或其他管理员更新后需要返回重选。接管规则同时检查内网去程与回程，在系统已建立连接的放行规则之前拦截未授权传输。该行为不会主动关闭终端上的套接字，也不保证撤回已进入缓冲区的数据。流量卸载、桥接旁路和其他独立转发路径需另行验证。

fw3 在实际恢复写入后额外等待约 1.25 秒复核，以覆盖竞争写入延后约 1 秒的情况。若被覆盖，最多重新尝试两次。日常只读检查不增加此等待。外部防火墙重载期间仍需依靠基础区域隔离。

#### 撤销

```sh
homenet-access disable wg_home
```

保留其他接口时继续运行守护服务。全部撤销后可停止并禁用 `/etc/init.d/homenet-access`。卸载使用 `opkg remove homenet-access`，会撤销组件管理的规则与生效授权，保留原始 WG 接口、密钥及用户自行创建的导入文件。卸载前确认基础防火墙区域仍能隔离接口。

### 导出客户端分流配置

已生效入口的「导出 / 扫码 → 客户端 YAML」提供三种模式。扫码分享链接仅包含节点，使用分流需要导入完整 YAML，并在客户端启用规则模式。仅经过客户端的连接受这些规则控制。服务选择只保留在本次导出弹窗内，不会改变家庭路由器上的服务归属、分流或断联设置。

| 客户端模式 | 回家 | 本机直连 |
| --- | --- | --- |
| 智能回家（默认） | 未命中国内规则的连接 | .cn 域名和 GeoIP 识别为 CN 的 IP |
| 全局回家 | 客户端接管的全部连接 | 无 |
| 按需回家 | 勾选的 GeoSite 服务，Telegram 另含对应 GeoIP，可选已允许的家庭内网网段 | 未命中的连接 |

默认拒绝回家流量的自动回落，入口不可用时回家请求会失败。手动选择「回落到本机直连」后，客户端会每 30 秒通过百度进行健康检查，超时为 5 秒。探测失败也可能触发切换，本机出口 IP 会暴露给目标服务。智能和全局模式中的授权内网网段、按需模式中勾选的授权内网网段始终只发往回家入口。上传下载使用的浏览器或系统可能自行保存导出文件，请妥善保管其中的凭据。

按需模式依赖客户端可用的 GeoSite 数据和可识别的目的域名，应用可能使用同一品牌以外的域名、加密 DNS 或硬编码 IP。请在设备上核对连接记录。智能模式的区域判断以客户端数据为准。普通监听器使用 VPN 私网地址时，请先确保该地址在客户端启用后仍可达。只有通过「原生 WireGuard」生成的文件会建立 WG 隧道。旧后端仍沿用原有便携 YAML。

### 网络诊断与分流查询

在概览中点「网络诊断」汇总资源、策略审计、服务器、订阅及接管状态，查看已保存落地池中内核当前选择、最近延迟、前置状态及历史样本中的连续失败。没有数据会显示未知。勾选最多四个落地池可按需探活，沿用原探活冷却限制，不改变断联选择。复制报告只包含运行状态、内存、审计结果和数量，不含 IP、域名、节点名和凭据。

「分流查询」可输入域名或 IP。选择「当前草稿」时不会保存或应用。「已保存配置」会对照上次应用记录、已发布文件和待应用配置。生成后又改动配置或凭据、暂存文件损坏时，需重新生成。「内核规则预计出口」根据正在运行的内核返回的规则顺序估算。缺少证据时会显示未知或仅供参考。预测复用编译规则顺序及本地规则缓存，按普通目标查询，不主动联网，不模拟全部协议、进程、动态解析、逻辑或加密 DNS 行为。规则不完整时只给出候选。DNS 策略显示编译结果中对应的规则集出口，不能代表实际加密 DNS 上游。实际路径独立读取当前有回包的连接，只返回可识别的本地节点和策略标识。查询目标只发给本地管理后端，不写入应用历史。

### 变更与回滚预览

草稿底栏提供「变更预览」，核对服务归属、落地池、断联方式和修改类别。维护页「保存记录」只保留本次会话最近五条摘要，刷新或退出即清空，不记录原始凭据。回滚对话框读取经过原有快照预检的清单，比较受管系统配置和分流文件是否变化。快照格式不支持或校验未通过时不作推断，实际回滚仍需原有确认和完整校验。

### 订阅与节点整理

订阅行会提示凭据指纹相同的来源，短指纹只能提示疑似重复。手动更新后在详情中显示本次新增和移出的节点数，按提供方的节点名称比较。改名会记为移出和新增各一次，缺少信息时不显示差值。页面不保存原始节点名称或订阅链接的历史。

「自建节点 → 批量管理节点」可为选中节点统一设置名称前缀和地区。改地区可能影响自动前置选择。仅未被落地池引用的节点可从本地草稿移除，服务端节点和凭据保留。网络诊断展示可用数量、前置异常和多个池共用的节点，VPS 列表会集中提示证书及运行状态异常。

预检和大规则检查互斥。如果提示忙碌，请等待当前操作完成。IP 网段重叠提示不等于可以安全删除，仍要核对优先级和域名解析选项。

### 规则体检

在「线路与分流 → 自定义规则」点击「规则体检」。先保存规则集来源的变更，确认缓存已更新。体检只读取本地缓存和当前规则，不会拉取订阅或写入配置。停用规则和后出现的完全重复规则默认勾选。出口不同、同出口覆盖及部分重叠需手动选择。国内组与直连即使当前走同一条线路，也按不同出口处理。

点击「预览移除」核对可能接手的规则，以及所选条目一起移除后 DNS 策略是否变化。点击「移入草稿」后仍需保存、同步并应用，期间可以放弃草稿。规则集来源、节点、落地池、断联设置保持原样。应用时沿用原有备份、检查和失败回滚流程。

只有完整域名、域名后缀和可解析的域名列表参与覆盖分析。可用内存低于 80 MiB 时，体检不会再启动第二个内核转换 MRS，改为分段读取本地 GeoSite。遇到大分类时只保留与本次域名和后缀相关的候选，合计最多 2048 条。候选用于提示重叠，不能证明规则可安全删除。低于 24 MiB 时跳过缓存读取。缓存缺失、资源不足、个人列表和复杂匹配会限制结果。预览不模拟实际流量，不能据此断言删除后一定走某条线路。命中数仅在能对上运行规则时显示，重载可能清零。刷新服务状态发现内置规则更新时间变化时，可在当前会话重新体检。

**断联时走哪里？** 需要手动选择「直接拒绝」或「改走代理出口」时，把服务分给 AI 专用或高质量 IP，再给该组绑定落地池。直接把服务分给自建落地池时，只使用池内节点和该池策略，不继承原业务组的回落或拒绝选项。修改服务归属不会改写这些选项。

### 故障切换与 DNS 实测

在 AI 专用或高质量 IP 的编辑窗口勾选「快速恢复」后，通常分别按 15 秒和 18 秒检查已绑定的落地池。连续两次拨号失败可触发额外检查。探测本身有时间开销，间隔不代表切换时限。默认关闭，弱网预设下暂停。手动回落和拒绝选择、订阅探测周期及落地池成员不变。

两个组都开启快速恢复、绑定的池和顺序完全相同，且一个组拒绝、另一个组回落时，拒绝组每 11 秒主动检查共享池。回落组按 17 秒周期在有流量时检查，空闲时可跳过重复探测。此时两组探测超时为 3.5 秒。仅部分重叠、池顺序不同、断联策略相同或只有一个组开启时，各自沿用原设置。

已有 TCP 连接无法迁移到另一个公网出口。断开后由应用重连。主节点恢复后，新连接可再次走主节点，仍正常的旧连接会继续使用原路径，直至关闭或应用重连。

「分流查询」默认只读本地数据。在已保存配置下查询公网域名后，可点击「实测 DNS」。该操作通过运行内核发起真实 A 记录查询，比较本次查询前后的加密 DNS 连接收发量，只展示脱敏路径。命中缓存、并发解析和连接提前关闭都可能导致证据不完整，不能把同一时间段的流量视作单个域名的确定证明。

若落地池已恢复且检测到仍在回落的 DNS 连接，可以二次确认「重建此组 DNS 连接」。操作仅关闭此组的备用加密 DNS 连接，可能中断正在进行的解析，不会断开普通应用连接。再次查询可能命中缓存，可换同组的另一个域名核对。

### 原有顺序与分层匹配

升级后默认沿用原有顺序。在「线路与分流 → 自定义规则」点击「原有顺序」，查看位置变化、可能改变出口的冲突和 DNS 策略变化。确认后只写入草稿。保存并执行「检查并生效」后才会影响网络。点击「分层匹配」可以预览切回原有顺序。

分层模式按以下顺序匹配，同一层内的自定义规则按列表顺序执行。

1. 系统规则、隧道及内网直连。
2. 强制规则、个人直连、广告拦截。强制例外可以放行被误拦截的域名。未启用广告拦截的档位保持关闭。
3. 已指定出口的服务。已确认存在包含关系时，子服务优先。未接管的子服务保留原出口。
4. 普通自定义规则、国内敏感服务及其他内置服务。
5. 补充规则、国内基础分流与最终兜底。

原前置规则默认转为普通，原后置规则转为补充。切换前请重点核对内网例外、广告白名单和国内敏感服务。编辑完整域名或域名后缀时，检测到冲突可保留原设置、保留选定优先级或设为强制例外。能确定单一服务时还可确认改整个服务，已有子服务例外可另行选择。共享域名、缓存不足及其他更靠前的规则会影响实际结果。

分层模式为完整域名、后缀和可用的域名规则集按匹配顺序生成 DNS 策略。直连和直连优先使用国内解析，系统保留域名沿用系统解析。拒绝、纯 IP、进程名及复杂条件不单独生成 DNS 出口。Telegram 域名与 IP 同步调整，IP 规则保留 `no-resolve`。不同匹配顺序不会修改手动回落或拒绝设置。

**English quick guide.** Edit a group or pool on the routing page, choose services and review exceptions before saving. Sync, review and apply. To undo an assignment, restore its default exit and repeat these steps. Assign a service to a business group to use its failover policy. A direct assignment to a pool uses only its members. After upgrading or rebooting, sync again before applying pending changes.

## 版本准备 PR 中的截图和服务关系

修改仓库根目录的 `VERSION` 后，运行 `python3 scripts/release-version.py --write`。准备环境需要 Python 3、Node.js 22 和 Docker。脚本同步版本引用，刷新服务关系，并通过 Docker 中固定版本的 Chromium 打开本地模拟控制台，生成总览（浅色和深色）、线路、入站和维护五张截图。首次运行需要下载镜像和锁定的测试依赖，截图阶段仅使用容器内的回环网络。

版本准备会核对 MetaCubeX/meta-rules-dat 的 `release` 和 `meta` 发布标记，再按两个固定提交读取 geosite.dat 和实际可下载的 MRS 目录。新增服务进入“新增服务”分类。移除已支持的服务、目录截断、发布标记不一致或输入校验失败时，停止更新并保留已有文件。仅当目录或服务关系有变化时更新锁定版本。完整包含关系只记录一次，部分重叠另行记录。

显式指定的服务和父级走同一出口，且中间没有冲突时，可以省去重复的子规则。参与这次去重判断的父规则和需要排除重叠的中间规则使用锁定版本和独立缓存，下次更新目录或关系时随新版本切换。其余内置规则仍按原周期更新。切换服务归属不会改动手动回落或拒绝选项。

默认 OpenWrt 部署将待生效配置、代际清单和短期预检记录放在内存盘 `/var/run/homenet-v4`。重启后或从旧暂存布局升级后，未生效的修改需要重新执行同步和预检。自定义暂存目录沿用原位置。已生效清单、正式配置、回滚数据和可用订阅备份继续保存在闪存。

生效时，内容逐字节一致且权限、属主和文件类型符合要求的配置与订阅备份会保留原文件。相同配置仍执行热重载和加载检查。一次同步中的内核探测、预检和状态刷新可共用同一份内核摘要，文件标识、大小、修改时间或状态变更时间变化时重新读取。完整预检通过后仍会重新计算输入摘要。

同一设备上，若新生成的配置和已生效文件完全一致，且内核、订阅、规则与地理数据的 SHA-256 校验均通过，可以在 15 分钟内复用上次成功的静态预检结果。命中不会延长有效期。文件缺失、变化或摘要不可用时重新预检。使用 `HOMENET_FORCE_PRECHECK=1 homenet sync` 可强制完整预检。每次生效仍会检查代际与运行状态。

成功生效后，系统登记已使用的版本化规则文件，保留当前和前一版本。更早的缓存退出保护满 7 天，且文件 7 天内没有更新，之后成功生效时才会清理。未登记的文件、符号链接、运行配置和其他 YAML 配置仍引用的文件会保留。回滚到前一版本后，两版均继续受保护。

命令行在重启后首次同步时会尝试创建运行时缓存目录。后续同步可按内核摘要复用已验证的版本和功能探测结果，内核发生变化就会重新探测。只读预演不会创建目录。内核版本无法识别且需检查多项出站能力时，程序会将每项能力分别放在独立的测试节点中，一次交给内核解析。内核拒绝时再逐项定位。遇到内存不足或任务取消则停止。修改生效规则后仍需校验整份候选配置。

内存紧张时，同步进程先归还一次编译后不再使用的内存，再按原有门槛检查可用余量。页面会区分等待内存和内核校验，预检通过后可查看分段耗时。总耗时还包含编译、文件校验和状态刷新。

完整预检将候选配置引用的 MRS 文件分段复制到私有临时目录，复制后复核文件是否变化。预检使用这些副本（合计最多 16 MiB）。设备在内存紧张时最多等待 135 秒，余量仍不足会取消本次预检。探测和静态预检执行期间每 100 毫秒检查一次内存，低于保护线时取消当前候选检查。热重载和恢复旧配置时，控制器必须报告对应的规则集已加载且条数大于零。更新失败后，请先检查规则源和可用内存，保留现有缓存。

将有变化的服务目录、关系表、锁定文件、规则版本和 `docs/assets/console-*.png` 与版本改动一并提交到面向 `dev` 的 PR。中英文 README 和文档首页共用这些图片。PR 的 `Verify release screenshots` 工作流会按固定提交和 SHA-256 复核服务关系，另行逐字节核对截图。本地可用 `python3 scripts/release-version.py --check-services --check-screenshots` 复核两项，也可单独运行其中一项。无参数检查核对版本引用、已提交目录与关系表的摘要、Web 服务清单和规则版本，正式发版时不拉取新规则。

## 离线网页资源

在 `homenet-web/assets/` 修改样式、英文词典、服务分类与图标，然后运行 `python3 scripts/release-version.py --write-web`。该命令只用本地文件生成 `www/app.css` 和 `www/lang-en.js`，版本准备也会自动生成。浏览器只解压静态 JSON，不下载外部资源。图标和解压器的授权见 `THIRD_PARTY_NOTICES.md`。

## 界面语言（中文 / English）

顶栏的「界面语言」选择中文或 English，默认跟随浏览器语言，只在本页内存中生效（刷新后按浏览器语言重新选择，不写入任何存储）。英文模式下，界面文字按词典 `www/lang-en.js` 逐段替换；用户输入的名称、主机名、ID 与技术字段（协议名、键名、CIDR、版本号、单位）保持原样。

*English summary: the topbar language selector switches between Chinese and English (default: browser language, memory only). Edit the English dictionary in `assets/en.json` and run `python3 scripts/release-version.py --write-web` from the repository root; `homenet-web/tests/lang.test.js` keeps it equal to the Chinese UI segments in the sources, so a new untranslated string fails the build.*
