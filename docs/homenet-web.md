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
| `homenet-web`（只读，11） | `status`、`snapshots`、`task_status`、`intent_get`、`secret_list`、`audit_v4`、`render_report`、`nezha_status`、`web_config`、`adopt_preview`、`sub_status`；以及 `session.access`、`session.destroy`（判断会话是否仍然有效、退出登录） |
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

## 版本准备 PR 中的文档截图

修改仓库根目录的 `VERSION` 后，在仓库根目录运行 `python3 scripts/release-version.py --write`。此命令同步版本引用，并通过 Docker 中固定版本的 Chromium 打开本地模拟控制台，生成总览（浅色和深色）、线路、入站和维护五张截图。首次运行需要下载镜像和锁定的测试依赖，截图阶段仅使用容器内的回环网络。

将有变化的 `docs/assets/console-*.png` 与版本改动一并提交到面向 `dev` 的 PR。中英文 README 和文档首页共用这些图片。PR 的 `Verify release screenshots` 检查会重新生成并逐字节核对；本地可用 `python3 scripts/release-version.py --check-screenshots` 复核。

## 界面语言（中文 / English）

顶栏的「界面语言」选择中文或 English，默认跟随浏览器语言，只在本页内存中生效（刷新后按浏览器语言重新选择，不写入任何存储）。英文模式下，界面文字按词典 `www/lang-en.js` 逐段替换；用户输入的名称、主机名、ID 与技术字段（协议名、键名、CIDR、版本号、单位）保持原样。

*English summary: the topbar language selector switches between Chinese and English (default: browser language, memory only). The English dictionary lives in `www/lang-en.js`; `homenet-web/tests/lang.test.js` keeps it equal to the Chinese UI segments in the sources, so a new untranslated string fails the build.*
