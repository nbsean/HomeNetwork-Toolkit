<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 独立控制台 `homenet-web`（Route A）

v1.3 起，HomeNet 的完整控制台由独立软件包 `homenet-web` 提供：一个只监听 LAN 地址的专用 uhttpd 实例，提供离线单页应用，并把同源的 `/ubus` JSON-RPC 请求转给 rpcd。它不依赖 LuCI，也不改动路由器现有的 uhttpd（LuCI）配置。

*English summary: `homenet-web` starts a dedicated uhttpd instance bound only to the LAN IPv4 address (plus one optional ULA/global IPv6) on port 8090 by default. It serves the offline SPA from `/usr/share/homenet/www` and proxies same-origin `/ubus` to rpcd. Without a LAN IPv4 address it does not start (fail-closed). It never binds a wildcard or WAN address, never uses `-a` (ACL bypass) or `-X` (CGI), and never touches `/etc/config/uhttpd` or the firewall.*

## 安装

```sh
opkg install homenet_*.ipk                    # 后端（已安装可跳过）
opkg install homenet-web_1.0.0-2_all.ipk
```

依赖：`uhttpd`、`uhttpd-mod-ubus`、`rpcd`、`homenet`。安装脚本会重载 rpcd（加载新的 ACL）、启用并启动服务。浏览器打开 `http://<路由器 LAN 地址>:8090/`，用路由器账户登录（默认用户名 `root`，可修改）。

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

| 组 | 方法 |
|---|---|
| `homenet-web`（只读） | `status`、`audit`、`snapshots`、`task_status`、`intent_get`、`secret_list`、`audit_v4`、`render_report`、`nezha_status`；以及 `session.access`、`session.destroy`（判断会话是否仍然有效、退出登录） |
| `homenet-web-diag` | `task_start_probe`、`task_start_nezha_pull` |
| `homenet-web-admin` | `task_start_sync`、`task_start_apply`、`task_start_rollback`、`intent_set`、`secret_set`、`secret_delete`、`inbound_rotate`、`inbound_export`、`nezha_import`、`task_start_vps_deploy`、`task_start_vps_cleanup`、`task_start_acme_renew` |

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

- 登录得到的 `ubus_rpc_session` 只保存在页面内存（闭包变量）中，刷新或关闭页面即失效；不使用 localStorage / sessionStorage / Cookie，也不写入 URL。
- 会话过期（rpcd `-32002` 且会话已失效）时弹出重新登录框，登录后**只重试一次**原来的请求。
- 退出登录调用 `session.destroy`。
- 页面没有任何外部请求；`www/` 只含真实的 `/ubus` 传输。测试用的模拟传输位于 `homenet-web/tests/`，不会进入 IPK（`build-ipk.sh` 发现即拒绝打包）。
- v1.3 功能（CDN 部署、VPS 清理、证书续期、CA 指纹、网络预设、探测范围）只在后端同时声明 `contract_max >= 3` 与 `capabilities` 中对应的键时显示，从不比较 `contract` 的取值。响应结构、ACL 分组与 `homenet_web` UCI 规则以仓库的 [contracts/](../contracts/README.md) 为准（其中说明了按 `capabilities` / `contract_max >=` 判定功能的方法）。
- 证书状态没有单独的后端方法：由 `capabilities.acme`、节点导出中的自有域名，以及最近一次 `task_start_acme_renew` 经 `task_status` 读到的结果推导。

## Route A 与 Route B

- **Route A（本包）**：浏览器 → 专用 uhttpd（LAN）→ `/ubus` → rpcd → `homenet`。路由器上不增加任何 Go HTTP 代码。
- **Route B（以后）**：可能的独立 HTTP 接口（内存中的 Bearer 令牌 + `fetch` 流式任务事件）。前端的 `apiClient`（`login` / `logout` / `call` / `subscribeTask`）与传输无关，届时只替换传输层，页面不变；仍不使用浏览器存储或 Cookie。
