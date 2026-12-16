# luci-app-homenet

<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

在 OpenWrt LuCI 中使用 HomeNetwork-Toolkit 控制台的插件。插件**不复制业务引擎**，只授权、调用、展示。

## LuCI 2：内嵌完整控制台

- 菜单 **服务 → HomeNet** 直接显示完整的 `homenet-web` 控制台（与独立控制台外观完全相同），不跳转到 8090 端口，也不需要再次登录：控制台在同源框架中使用当前 LuCI 登录会话与 ubus 路径（只在内存中读取，不写入任何存储或地址）。
- 实现：本插件安装一个链接 `/www/luci-static/resources/homenet-web -> /usr/share/homenet/www`（不复制文件），视图 `view/homenet/console.js` 以框架方式加载 `/luci-static/resources/homenet-web/index.html`。框架隔离样式：路由器主题与控制台互不影响。
- 未安装 `homenet-web` 时链接失效，页面显示安装提示。

## LuCI 1：精简卡片

- 基于 OpenWrt 21.02 的 LuCI 1 固件只有一个页面：使用与控制台相同视觉语言的状态卡片（运行状态、当前代际、配置模式、审计失败 / 告警计数），以及独立控制台的**启用开关**、**端口**与「打开 HomeNet 控制台」按钮（`http://<当前访问地址>:<端口>/`，控制台关闭或未运行时按钮不可用并给出提示）。
- 保存走 LuCI 的 CSRF 令牌（仅 POST），控制器在当前会话的 rpcd ACL 允许 `web_config_set` 后才调用，从不以 root 直调。

## 控制台开关与端口（两种界面相同）

- 后端方法 `web_config`（读）/ `web_config_set`（管理）只修改 UCI `homenet_web.main.enabled` / `.port`，并只重启 `homenet-web` 自己的服务；从不修改 LuCI 所用的 `uhttpd.main`（80/443）、网络、防火墙或代理插件。
- 端口 1024–65535；拒绝 80、443、9090、代理内核正在使用的端口与外部回连入口端口。关闭独立控制台后，LuCI 2 内嵌控制台仍可使用。
## 权威实现（单一事实源）

- 策略含义、核心身份判定、事务/恢复流程由 `homenet`（Go 二进制，`/usr/bin/homenet`）负责；本插件**不重实现**这些逻辑。
- LuCI 1 卡片读取 `status`、`audit_v4`、`web_config`，只写 `web_config_set`；LuCI 2 内嵌控制台按 ACL 三组（read / diag / admin）调用与独立控制台相同的方法。
- 运行核心生效配置的“权威定位”在 `homenet` CLI（`internal/runtime`）；插件只声称它能**证明**的事实（见下），不凭猜测下结论。

## P1 契约

- `status`：配置态/运行态/内存/OOM/UCI 只读快照/事务状态。所有输出字段经同一套脱敏 + JSON 编码；UCI 字段按白名单校验（未知枚举 -> `null`）。
- `audit`：**只做策略审计**，不枚举快照目录。一次读取、一次解析输出：受保护自建池（type/过滤状态）、三个敏感组隔离结论、`rule-providers` 段计数。
- `snapshots`：**单次枚举**快照目录，返回 `total` / `truncated` / `latest_epoch` / `latest_mtime` / `snapshots:[{name,size,mtime}]`。只认引擎命名 `openclash-backup-<YYYYmmdd-HHMMSS>-<pid>-<8hex>.tar.gz` 的普通文件，排除软链与无关名，不读归档正文、不读 `.sha256` 侧车。
- 无写方法；目录不可用返回 `E_UNAVAILABLE`；未知方法非零退出。
- 三个方法均无业务参数：`call` 忽略 rpcd 请求 envelope（stdin 内容），从不把它当输入；真实 `/ubus` 的访问由 rpcd ACL 控制。

## LuCI 1 / LuCI 2 双栈与 /ubus

- LuCI 2（23.05+）用客户端 JS：`htdocs/luci-static/resources/view/homenet/console.js`（内嵌 homenet-web 控制台）。
- 基于 OpenWrt 21.02 的 LuCI 1 厂商固件无 `rpc.js`：控制器 `root/usr/lib/lua/luci/controller/homenet.lua` 检测到 LuCI 2 时直接 `return`，仅在 LuCI 1 注册一个卡片页面与一个仅 POST 的保存动作；页面以当前登录会话读取：会话 id 取自 `luci.dispatcher.context.authsession`，先经进程内 `luci.util.ubus("session", "access", {ubus_rpc_session, scope="ubus", object="homenet", function=<method>})` 校验，仅 `access == true` 时才 `luci.util.ubus("homenet", <method>, {})`，`pcdata` 转义，**不写 UCI、不重启服务、不传用户输入**。
- 安全边界：LuCI 1 页面与 `/ubus`、LuCI 2 客户端执行同一份 rpcd ACL（read 组 `luci-app-homenet`）；会话无该权限时显示「当前账号无权查看」，无会话或无 `luci.util.ubus` 时显示「不可用」，均不调用 homenet 方法，也不回退到 root 直调；会话 id 不进页面、日志、URL 或命令行。依据：openwrt/luci `openwrt-21.02` 的 `modules/luci-base/luasrc/dispatcher.lua`、`libs/luci-lib-base/luasrc/util.lua`，openwrt/rpcd `session.c`。

## loaded 判定（只认精确 `-f`）

- 配置对象由受控来源确定：UCI `openclash.config.config_path`（存在且落在 OpenClash 目录内）优先，否则固定兜底路径；拒绝 `..`、软链、不可读路径。
- 核心进程的 `-f` 指向选定的配置文件，或指向 OpenClash 为 `config/<文件名>.yaml` 生成的根目录同名运行副本时，显示「已加载」。也支持 `.yml`。运行副本允许包含 OpenClash 加工过的设置。缺少明确路径、发现多个内核或路径不匹配时显示「未知」。没有内核运行时显示「未加载」。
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
for m in status snapshots; do
  echo "== $m =="
  time ( echo '{}' | /usr/libexec/rpcd/homenet call "$m" >/dev/null )
done

# 经 ubus CLI（真实 rpcd 路径）
time ubus call homenet status  '{}'
time ubus call homenet snapshots '{}'
```

## 布局

- `/usr/libexec/rpcd/homenet` — 安装时创建的软链，指向 `/usr/bin/homenet`（Go rpcd 后端：只读 status / snapshots / audit_v4 等与 task_* 方法；契约 4，每个回复带 envelope），仓库内不再有 sh handler。
- `root/usr/share/rpcd/acl.d/luci-app-homenet.json` — ACL（read / diag / admin 三组；read 组含 `homenet_web` UCI 只读与 `session.access`）。
- `root/usr/share/luci/menu.d/luci-app-homenet.json` — 菜单（服务 → HomeNet，单一入口）。
- `htdocs/luci-static/resources/view/homenet/console.js` — LuCI 2 内嵌控制台视图。
- `/www/luci-static/resources/homenet-web` — 安装时创建的链接，指向 `/usr/share/homenet/www`（homenet-web 文件）。
- `root/usr/lib/lua/luci/controller/homenet.lua` — LuCI 1 控制器（LuCI 2 时 early-return）。
- `root/usr/lib/lua/luci/view/homenet/overview.htm` — LuCI 1 精简卡片。
- `Makefile` / `build-ipk.sh` — IPK 打包（21.02 / 23.05 / 24.10）。
