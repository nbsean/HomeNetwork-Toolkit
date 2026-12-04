# luci-app-homenet

<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

只读 LuCI 插件：在 OpenWrt LuCI 中显示 HomeNetwork-Toolkit 的**状态卡片**（运行状态、当前代际、配置模式、审计失败/告警计数）和**安全审计与快照**页，并提供打开独立控制台 `homenet-web` 的入口。插件**不复制业务引擎**，只授权、调用、展示。

## 状态卡片与控制台入口（v1.3）

- 完整控制台（编排、入站、Nezha、维护等）已移到独立软件包 `homenet-web`（见 [docs/homenet-web.md](../docs/homenet-web.md)）。本插件不再包含控制台页面。
- 状态卡片读取 `status` 与 `audit_v4`。审计不可用或返回格式异常时显示「审计不可用」，不会显示为通过。
- 入口链接为 `http://<浏览器当前访问路由器所用的地址>:<端口>/`，端口取自 UCI `homenet_web.main.port`（缺省 8090）。只有 `/etc/config/homenet_web` 存在、`enabled` 不为 `0` 且端口合法时才显示按钮；未安装时显示「安装 homenet-web 以使用完整控制台」和 opkg 命令，基本状态照常显示。
- 为读取端口，read 组额外授予 `homenet_web` 的 UCI 只读权限（`ubus uci.get`），不涉及其他 UCI 配置。

## 权威实现（单一事实源）

- 策略含义、核心身份判定、事务/恢复流程由 `homenet`（Go 二进制，`/usr/bin/homenet`）负责；本插件**不重实现**这些逻辑。
- LuCI 页面只调用只读方法：状态卡片用 `status`、`audit_v4`，审计页用 `audit`、`snapshots`。ACL 的 diag / admin 组保持不变，供 `ubus` 命令行和已有调用方继续使用；本插件页面不调用写方法。
- 运行核心生效配置的“权威定位”在 `homenet` CLI（`internal/runtime`）；插件只声称它能**证明**的事实（见下），不凭猜测下结论。

## P1 契约

- `status`：配置态/运行态/内存/OOM/UCI 只读快照/事务状态。所有输出字段经同一套脱敏 + JSON 编码；UCI 字段按白名单校验（未知枚举 -> `null`）。
- `audit`：**只做策略审计**，不枚举快照目录。一次读取、一次解析输出：受保护自建池（type/过滤状态）、三个敏感组隔离结论、`rule-providers` 段计数。
- `snapshots`：**单次枚举**快照目录，返回 `total` / `truncated` / `latest_epoch` / `latest_mtime` / `snapshots:[{name,size,mtime}]`。只认引擎命名 `openclash-backup-<YYYYmmdd-HHMMSS>-<pid>-<8hex>.tar.gz` 的普通文件，排除软链与无关名，不读归档正文、不读 `.sha256` 侧车。
- 无写方法；目录不可用返回 `E_UNAVAILABLE`；未知方法非零退出。
- 三个方法均无业务参数：`call` 忽略 rpcd 请求 envelope（stdin 内容），从不把它当输入；真实 `/ubus` 的访问由 rpcd ACL 控制。

## LuCI 1 / LuCI 2 双栈与 /ubus

- LuCI 2（23.05+）用客户端 JS：`htdocs/luci-static/resources/view/homenet/*.js`，经 `rpc.js` 调 `homenet` 方法。
- 基于 OpenWrt 21.02 的 LuCI 1 厂商固件无 `rpc.js`：控制器 `root/usr/lib/lua/luci/controller/homenet.lua` 检测到 LuCI 2 时直接 `return`，仅在 LuCI 1 注册两个只读页面（状态卡片、安全审计与快照）；页面以当前登录会话读取：会话 id 取自 `luci.dispatcher.context.authsession`，先经进程内 `luci.util.ubus("session", "access", {ubus_rpc_session, scope="ubus", object="homenet", function=<method>})` 校验，仅 `access == true` 时才 `luci.util.ubus("homenet", <method>, {})`，`pcdata` 转义，**不写 UCI、不重启服务、不传用户输入**。
- 安全边界：LuCI 1 页面与 `/ubus`、LuCI 2 客户端执行同一份 rpcd ACL（read 组 `luci-app-homenet`）；会话无该权限时显示「当前账号无权查看」，无会话或无 `luci.util.ubus` 时显示「不可用」，均不调用 homenet 方法，也不回退到 root 直调；会话 id 不进页面、日志、URL 或命令行。依据：openwrt/luci `openwrt-21.02` 的 `modules/luci-base/luasrc/dispatcher.lua`、`libs/luci-lib-base/luasrc/util.lua`，openwrt/rpcd `session.c`。

## loaded 判定（只认精确 `-f`）

- 配置对象由受控来源确定：UCI `openclash.config.config_path`（存在且落在 OpenClash 目录内）优先，否则固定兜底路径；拒绝 `..`、软链、不可读路径。
- 只有核心进程 cmdline 的**精确 `-f` 路径**等于审计配置时，才标 `已加载`；核心运行但无 `-f`/不一致 -> `未知`；无核心 -> `未加载`；配置文件存在 -> `已配置`。
- **不凭 `-d` 目录猜测**生效配置；无法确认就显示未知。

## 依赖与限制

- 后端为静态 Go 二进制 `homenet`（rpcd 插件经软链调用），运行时**无 Python/Node/jshn 依赖**。
- JSON 编码由 Go `encoding/json` 单次写出（不再依赖 libubox jshn）；脱敏由 `internal/redact` 负责。
- SDK 实构建与真机（ubus/rpcd）验收：**NOT_TESTED**，需 Linux SDK / OpenWrt 环境授权。
- 本插件不写入、不输出任何密钥/节点/订阅 URL。

## 验收 / 计时（reviewer 可复现）

在设备上对三个方法各计时（直接 handler 调用，或经 ubus CLI 走真实 rpcd 路径）：

```sh
# 直接 handler 调用
for m in status audit snapshots; do
  echo "== $m =="
  time ( echo '{}' | /usr/libexec/rpcd/homenet call "$m" >/dev/null )
done

# 经 ubus CLI（真实 rpcd 路径）
time ubus call homenet status  '{}'
time ubus call homenet audit   '{}'
time ubus call homenet snapshots '{}'
```

## 布局

- `/usr/libexec/rpcd/homenet` — 安装时创建的软链，指向 `/usr/bin/homenet`（Go rpcd 后端：只读 status/audit/snapshots 与 P2 task_* 方法），仓库内不再有 sh handler。
- `root/usr/share/rpcd/acl.d/luci-app-homenet.json` — ACL（read / diag / admin 三组；read 组含 `homenet_web` UCI 只读）。
- `root/usr/share/luci/menu.d/luci-app-homenet.json` — 菜单（HomeNet → 运行总览、安全审计与快照）。
- `htdocs/luci-static/resources/view/homenet/overview.js` / `audit.js` — LuCI 2 状态卡片 / 审计视图。
- `root/usr/lib/lua/luci/controller/homenet.lua` — LuCI 1 控制器（LuCI 2 时 early-return）。
- `root/usr/lib/lua/luci/view/homenet/*.htm` — LuCI 1 只读页面。
- `Makefile` / `build-ipk.sh` — IPK 打包（21.02 / 23.05 / 24.10）。
