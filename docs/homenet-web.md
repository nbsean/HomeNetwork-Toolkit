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

| 组 | 方法（共 31 个，以 `contracts/acl-groups.json` 为准） |
|---|---|
| `homenet-web`（只读，12） | `status`、`snapshots`、`task_status`、`intent_get`、`secret_list`、`audit_v4`、`render_report`、`nezha_status`、`web_config`、`adopt_preview`、`sub_status`、`service_rules`；以及 `session.access`、`session.destroy`（判断会话是否仍然有效、退出登录） |
| `homenet-web-diag`（4） | `task_start_probe`、`task_start_nezha_pull`、`task_start_data_refresh`、`task_start_sub_update` |
| `homenet-web-admin`（15） | `task_start_sync`、`task_start_apply`、`task_start_rollback`、`intent_set`、`secret_set`、`secret_delete`、`inbound_rotate`、`inbound_export`、`nezha_import`、`task_start_acme_renew`、`web_config_set`、`task_start_adopt`、`task_start_adopt_restore`、`task_start_vps_discover`、`task_start_vps_nodes` |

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
  - 「线路与分流」：常规设置、全局网络预设与自定义规则集收入「更多设置」（有未生效修改或预检命中时自动展开），自建节点列表收入「自建节点明细」；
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
- 接口：`POST /api/v1/call/<方法>`（只接受 `contracts/acl-groups.json` 中的 31 个方法，请求体为参数 JSON，最大 64 KiB），`GET /api/v1/tasks/<task_id>/events`（SSE，任务结束或客户端断开即关闭，最多 8 路），`GET /api/v1/health`（无需令牌）。未认证返回 401 `E_AUTH`。
- 控制台页面在启动时探测 `api/v1/health`：由 `homenet-serve` 提供时使用令牌登录与 REST/SSE；由 uhttpd 提供时照旧使用 `/ubus`。
- 不做的事（按设计）：没有多用户与权限分级、没有 TLS 证书申请、没有数据库；需要这些能力时请使用 Route A。

<a id="service-routing"></a>

## 按服务选择出口

在「线路与分流」中，编辑 **AI 专用**、**高质量 IP** 或一个 **自建落地池**。服务目录来自 MetaCubeX/meta-rules-dat。打开目录不会加载全部规则文件，最终配置只引用所需的规则集。旧版后端没有声明服务能力时，控制台隐藏相应入口。

1. 在「适用服务」勾选单项，或勾选常用分类标题选择该行全部服务。「更多服务」可按分类筛选或搜索。精简模式不启用 YouTube、Netflix 和 Spotify 的独立规则。
2. 核对弹窗底部的变动。例如把 Google 分给新池时，如果 YouTube 已有独立出口，默认保留该例外。选择「一并接管」才会一起转移。接管检查失败时可以重试，原配置不会因此被覆盖。
3. 保存到草稿，保存配置后执行同步。检查预览再生效。要撤销某项覆盖，在「服务出口与规则更新」中将该项改回「跟随默认」，再保存、同步和生效。
4. 「刷新状态」读取控制器报告的更新时间，不会强制下载规则。规则由父级覆盖时可查看父级状态。控制器不可用时，不能据此判断规则已失效。

**断联时走哪里？** 需要手动选择「直接拒绝」或「改走代理出口」时，把服务分给 AI 专用或高质量 IP，再给该组绑定落地池。直接把服务分给自建落地池时，只使用池内节点和该池策略，不继承原业务组的回落或拒绝选项。修改服务归属不会改写这些选项。

**DNS 和匹配顺序**。域名规则按出口生成 DNS 策略，直连和直连优先使用国内解析，拒绝规则不会创建专用远程解析出口。Telegram 的域名和 IP 规则一起调整，IP 规则保留 `no-resolve`。既有高优先级自定义规则和国内敏感例外仍优先。按域名分流无法保证某个应用的所有连接都命中。

**English quick guide.** Edit a group or pool on the routing page, choose services and review exceptions before saving. Sync, review and apply. To undo an assignment, restore its default exit and repeat these steps. Assign a service to a business group to use its failover policy. A direct assignment to a pool uses only its members. After upgrading or rebooting, sync again before applying pending changes.

## 版本准备 PR 中的截图和服务关系

修改仓库根目录的 `VERSION` 后，运行 `python3 scripts/release-version.py --write`。准备环境需要 Python 3、Node.js 22 和 Docker。脚本同步版本引用，刷新服务关系，并通过 Docker 中固定版本的 Chromium 打开本地模拟控制台，生成总览（浅色和深色）、线路、入站和维护五张截图。首次运行需要下载镜像和锁定的测试依赖，截图阶段仅使用容器内的回环网络。

版本准备会核对 MetaCubeX/meta-rules-dat 的 `release` 和 `meta` 发布标记，再按两个固定提交读取 geosite.dat 和实际可下载的 MRS 目录。新增服务进入“新增服务”分类。移除已支持的服务、目录截断、发布标记不一致或输入校验失败时，停止更新并保留已有文件。仅当目录或服务关系有变化时更新锁定版本。完整包含关系只记录一次，部分重叠另行记录。

显式指定的服务和父级走同一出口，且中间没有冲突时，可以省去重复的子规则。参与这次去重判断的父规则和需要排除重叠的中间规则使用锁定版本和独立缓存，下次更新目录或关系时随新版本切换。其余内置规则仍按原周期更新。切换服务归属不会改动手动回落或拒绝选项。

默认 OpenWrt 部署将待生效配置、代际清单和短期预检记录放在内存盘 `/var/run/homenet-v4`。重启后或从旧暂存布局升级后，未生效的修改需要重新执行同步和预检。自定义暂存目录沿用原位置。已生效清单、正式配置、回滚数据和可用订阅备份继续保存在闪存。

生效时，内容逐字节一致且权限、属主和文件类型符合要求的配置与订阅备份会保留原文件。相同配置仍执行热重载和加载检查。一次同步中的内核探测、预检和状态刷新可共用同一份内核摘要，文件标识、大小、修改时间或状态变更时间变化时重新读取。完整预检通过后仍会重新计算输入摘要。

同一设备上，若新生成的配置和已生效文件完全一致，且内核、订阅、规则与地理数据的 SHA-256 校验均通过，可以在 15 分钟内复用上次成功的静态预检结果。命中不会延长有效期。文件缺失、变化或摘要不可用时重新预检。使用 `HOMENET_FORCE_PRECHECK=1 homenet sync` 可强制完整预检。每次生效仍会检查代际与运行状态。

成功生效后，系统登记已使用的版本化规则文件，保留当前和前一版本。更早的缓存退出保护满 7 天，且文件 7 天内没有更新，之后成功生效时才会清理。未登记的文件、符号链接、运行配置和其他 YAML 配置仍引用的文件会保留。回滚到前一版本后，两版均继续受保护。

完整预检在临时目录中使用候选配置引用的 MRS 副本（合计最多 16 MiB）。设备在内存紧张时最多等待 135 秒，余量仍不足会取消本次预检。探测和静态预检执行期间每 100 毫秒检查一次内存，低于保护线时取消当前候选检查。热重载和恢复旧配置时，控制器必须报告对应的规则集已加载且条数大于零。更新失败后，请先检查规则源和可用内存，保留现有缓存。

将有变化的服务目录、关系表、锁定文件、规则版本和 `docs/assets/console-*.png` 与版本改动一并提交到面向 `dev` 的 PR。中英文 README 和文档首页共用这些图片。PR 的 `Verify release screenshots` 工作流会按固定提交和 SHA-256 复核服务关系，另行逐字节核对截图。本地可用 `python3 scripts/release-version.py --check-services --check-screenshots` 复核两项，也可单独运行其中一项。无参数检查核对版本引用、已提交目录与关系表的摘要、Web 服务清单和规则版本，正式发版时不拉取新规则。

## 离线网页资源

在 `homenet-web/assets/` 修改样式、英文词典、服务分类与图标，然后运行 `python3 scripts/release-version.py --write-web`。该命令只用本地文件生成 `www/app.css` 和 `www/lang-en.js`，版本准备也会自动生成。浏览器只解压静态 JSON，不下载外部资源。图标和解压器的授权见 `THIRD_PARTY_NOTICES.md`。

## 界面语言（中文 / English）

顶栏的「界面语言」选择中文或 English，默认跟随浏览器语言，只在本页内存中生效（刷新后按浏览器语言重新选择，不写入任何存储）。英文模式下，界面文字按词典 `www/lang-en.js` 逐段替换；用户输入的名称、主机名、ID 与技术字段（协议名、键名、CIDR、版本号、单位）保持原样。

*English summary: the topbar language selector switches between Chinese and English (default: browser language, memory only). Edit the English dictionary in `assets/en.json` and run `python3 scripts/release-version.py --write-web` from the repository root; `homenet-web/tests/lang.test.js` keeps it equal to the Chinese UI segments in the sources, so a new untranslated string fails the build.*
