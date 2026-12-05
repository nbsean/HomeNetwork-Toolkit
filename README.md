# HomeNetwork-Toolkit

[简体中文](README.md) | [English](README.en.md)

HomeNetwork-Toolkit 是一套面向 OpenWrt 家庭路由器的声明式运维工具，用来管理 OpenClash（Mihomo 内核）。你只需描述想要的策略，`homenet` 负责把它编译成配置，再以带快照、探活和自动回滚的事务方式发布到路由器。它适合自己维护 OpenWrt 路由器、在低内存设备上运行 OpenClash 的个人用户。它**不是**代理内核、订阅服务或通用防火墙管理器：既不替代 OpenClash 或 Mihomo，也不会修改防火墙规则。

## 目录

- [架构概览](#架构概览)
- [功能矩阵](#功能矩阵)
- [运行环境要求](#运行环境要求)
- [快速开始](#快速开始)
- [升级指南](#升级指南)
- [安全与备份](#安全与备份)
- [仓库目录与边界](#仓库目录与边界)
- [分支与贡献规范](#分支与贡献规范)
- [许可证](#许可证)
- [致谢](#致谢)

## 架构概览

```text
 浏览器（LuCI）
   │  LuCI 2（23.05+）：客户端 JS 视图（htdocs/）
   │  LuCI 1（基于 21.02）：Lua 控制器 + .htm 页面（root/usr/lib/lua/）
   ▼
 /ubus ──► rpcd ──► /usr/libexec/rpcd/homenet ──(软链)──┐
                     ACL：read / diag / admin 三组        │
                                                         ▼
 SSH 终端 ─────────────────────────────────────►  /usr/bin/homenet
                                                 （Go 静态单二进制：CLI + rpcd 后端）
                                                         │
               ┌─────────────────────────────────────────┼───────────────────────┐
               ▼                                         ▼                       ▼
   v3：/etc/openclash/sec_providers/secrets.yaml   v4：/etc/homenet/          Nezha V2 面板
       → 模板渲染                                  intent.json + secrets.yaml  （只读拉取 /
                                                   → 编译器 → 暂存代际          一键部署）
               └──────────────┬──────────────────────────┘
                              ▼
            事务引擎：快照 → 停服 → 发布 → 启服 → 探活 → 提交 / 自动回滚
                              ▼
                 OpenClash + Mihomo 内核（clash_meta）
```

| 组件 | 说明 |
|---|---|
| `homenet`（IPK `homenet`） | Go 编写、`CGO_ENABLED=0` 静态链接的单一二进制，安装为 `/usr/bin/homenet`。同一个文件既是命令行工具，也是 rpcd 后端（通过 `/usr/libexec/rpcd/homenet` 软链被调用时进入 rpcd 模式）。 |
| rpcd ubus 插件 | 对象名 `homenet`。只读方法有 `status`、`audit`、`snapshots`、`intent_get`、`secret_list`、`audit_v4`、`render_report`、`nezha_status` 等；写方法以 `task_start_*` 异步任务或带锁的配置写入实现，访问权限由 rpcd ACL 控制。 |
| `luci-app-homenet` | LuCI 1 / LuCI 2 双外壳。检测到 `rpc.js` 时视为 LuCI 2，由 JS 视图渲染；否则由 Lua 控制器注册同名页面。两套外壳调用同一组 ubus 方法，执行同一份 ACL。自 1.0.0-20 起（v1.4.0 发布版为 1.0.0-22）只含状态卡片、安全审计与快照页，以及打开 `homenet-web` 的入口。 |
| `homenet-web`（v1.3.0 起，推荐） | 独立的完整控制台：专用 uhttpd 实例只监听 LAN 地址（默认端口 8090），提供离线单页应用，经同源 `/ubus` 调用 rpcd，不依赖 LuCI。见 [docs/homenet-web.md](docs/homenet-web.md)。 |
| v3 / v4 模式 | 判定依据是 `/etc/homenet/intent.json`（可用 `HOMENET_ETC` 覆盖目录）是否存在。**不存在**时为 v3，沿用 `secrets.yaml` 加模板渲染的路径；**存在且有效**时为 v4，走意图编译器；**存在但无效**时拒绝执行 sync/apply，也不会回退到 v3。 |

## 功能矩阵

下表只列出已合入 `dev` 分支的功能。“起始版本”指首次带有该功能的 `homenet` 包版本。

| 功能 | 说明 | 状态 / 起始版本 |
|---|---|---|
| 五命令统一入口 | `init` / `sync` / `apply` / `doctor` / `rollback`；其中 `sync` / `apply` / `init` / `rollback` 支持 `--dry-run` 预演，`doctor` 本身只读；不带参数运行时进入交互菜单 | 已发布 · 1.0.0-4 |
| 事务化发布与自动回滚 | `apply` 依次执行：加锁 → 预检 → 白名单快照（带 `.sha256`）→ 写入 pending 标记 → 停服、清缓存 → 原子发布 → 启服 → 探活。任一阶段失败或收到信号都会自动恢复快照。退出码含义：0 成功 / 1 错误（含预检失败）/ 2 失败并已回滚 / 3 回滚失败 | 已发布 · 1.0.0-4 |
| 显式回滚 | `homenet rollback [快照文件]`：校验清单完整性后原子恢复。显式指定的快照如果不存在或校验失败，直接报错，不会静默改用其他快照 | 已发布 · 1.0.0-4 |
| v4 意图与凭据库 | `intent.json` 中不存放任何明文凭据，只引用 `secrets.yaml` 凭据库中的条目。写入需持有 `.cfg.lock` 锁，并按 `base_revision` 做乐观并发校验 | 已发布 · 1.0.0-5 |
| v4 意图编译 | 用三色 DFS 检查不变量 I-1~I-5（无环、前置组不回指自身、中转拨号约束、敏感组隔离、回读一致）和 C1-C10 规则顺序；结果写入暂存代际 `g4-…`；`apply --generation <id>` 只发布与之绑定的代际，意图或凭据摘要发生变化时返回 `E_STALE` | 已发布 · 1.0.0-6 |
| `audit_v4` / `render_report` | 只读的 v4 审计与渲染报告，供 LuCI 显示（配置漂移、意图漂移、能否发布） | 已发布 · 1.0.0-6 |
| 外部回连入站隔离 | 监听器分为 `local`（回环或隧道地址）和 `public`（只能绑定 `0.0.0.0` / `::`，且必须使用加密协议）两种。每个监听器只经过自己的 `sub-rules`，规则前缀分三段隔离：路由器地址与回环地址拒绝、`lan_allow` 直连、其余私网地址拒绝。工具从不修改防火墙，WAN 端口需要手动放行 | 已发布 · 1.0.0-7 |
| 入站凭据轮换与导出 | `homenet inbound rotate` / `inbound export`，导出格式支持 `uri` / `clash-node` / `clash-portable` / `json`；导出内容从不包含服务端私钥 | 已发布 · 1.0.0-7 |
| Nezha V2 只读同步 | 使用只读 PAT 调用面板 MCP 接口，工具限定为 `meta.whoami`、`server.list`、`server.get`、`fs.read` 这个封闭集合。服务器需在 `vps_whitelist` 白名单内（最多 16 台），面板地址仅允许 HTTPS。令牌权限过宽时只给出警告，拉取结果写入 LKG 缓存。导入需用 `homenet nezha import` 手动执行，导入后不会自动 sync/apply | 已发布 · 1.0.0-8 |
| 一键 VPS 部署 | `homenet vps deploy`：一次性部署 PAT 只从标准输入读取，权限必须限定在目标服务器上。部署脚本经 Nezha 推送到 VPS，安装固定版本并校验 SHA256 的 Xray，生成 VLESS-Reality 或 Hysteria2 节点（`--protocol`；Hysteria2 使用 VPS 本机签发的自签证书与随机中性主机名，按证书指纹校验，防火墙只检测不修改），再通过只读通道取回导出结果；`homenet nezha export` 打印 Hysteria2 分享链接。部署脚本从不在路由器上运行 | 已发布 · 1.0.0-9（Hysteria2：1.0.0-17） |
| VPS 节点清理 | 在 VPS 上手动执行 `deploy-node.sh --remove vless-reality|hysteria2 [--vps-id ID]`（移除单个协议的单元、配置、凭据与节点，并从剩余节点重建导出；最后一个节点时删除导出）或 `--uninstall`（完整卸载全部托管文件，空目录才删除）；幂等，从不修改防火墙，不与路由器触发的部署并发执行 | 已发布 · 1.0.0-18 |
| v3→v4 订阅缓存预置 | 首次 v4 apply 时，如果某个 v4 订阅 URL 与 v3 订阅完全相同，就复用 v3 已有的 provider 缓存作为种子（PR #13）。预置失败只给出警告，不会中断事务 | 已发布 · 1.0.0-11 |
| Smart 改写容忍 | OpenClash 开启 Smart 时，会把渲染出的 `url-test` / `load-balance` 组改写为 `smart`。v4 运行时漂移检查只容忍这一种改写（PR #14） | 已发布 · 1.0.0-12 |
| DNS 跟随落地组 | 编译器按规则顺序生成 `nameserver-policy`，让远端 DoH 带上 `#<落地组>` 跟随对应出口；`respect-rules: false`；国内与直连优先的目标走国内 DoH。运行时 DNS 段同样纳入漂移检查（PR #16） | 已发布 · 1.0.0-13 |
| LuCI 1 / LuCI 2 双支持 | LuCI 2 使用 JS 视图，LuCI 1 使用 Lua 控制器加 `.htm`。v1.2.0 菜单包括“运行总览”“安全审计与快照”“HomeNet 控制台” | 已发布（luci-app-homenet 1.0.0-18） |
| 独立控制台 `homenet-web` | 完整控制台从 LuCI 移到独立软件包：只监听 LAN 的专用 uhttpd（端口在 `/etc/config/homenet_web` 配置，默认 8090），自带 rpcd ACL，不依赖 LuCI | 已发布（homenet-web 1.0.0-2 起；v1.4.2 为 1.0.0-6） |
| LuCI 中的控制台 | LuCI 2：「服务 → HomeNet」内嵌完整 homenet-web 控制台（同一登录会话，不跳转端口）；LuCI 1：一张状态卡片，含独立控制台开关、端口与「打开 HomeNet 控制台」按钮 | 已发布（v1.5.0，luci-app-homenet 1.0.0-23） |
| 接管现有配置与热重载（v1.6.0） | 只读预览路由器上正在使用的代理插件配置并逐项说明迁移结果（订阅、规则集、规则、策略组、经前置拨号的自建节点）；确认后备份并迁移到 v4，失败自动撤销，可一键恢复。之后只改订阅、节点、策略组或规则时经内核控制器重新加载，不重启代理插件与 dnsmasq；需要重启的改动须确认维护窗口 | 已发布（v1.6.0，homenet 1.0.0-35） |
| 控制台配置补齐（v1.4.0） | `homenet-web` 新增常规设置（IPv6 开关、地理数据加载、进程匹配、默认探测间隔、规则档位）、外部回连网段与入口的增删改（证书、公网端点与入站凭据只写不回显）、节点面板设置（面板地址与只读令牌只写不回显、服务器白名单）与凭据列表（未被引用的凭据可删除）；均不改动后端 | 已发布（homenet-web 1.0.0-4） |
| 中英双语界面（v1.4.0） | 顶栏选择中文 / English，默认跟随浏览器语言，不写入任何存储；用户数据与技术字段保持原样 | 已发布（homenet-web 1.0.0-4） |
| 统一结果信封（v1.4.0） | 每个 ubus 回复附加 `envelope`（`code` / `detail_code` / 状态机器码），由 `capabilities.envelope_v3` 声明；原有字段与 `contract: 2` 不变，契约见 [contracts/](contracts/README.md) | 已发布（homenet 1.0.0-33） |
| 独立服务模式 `homenet-serve`（v1.4.0，可选） | 不经 uhttpd / rpcd 的独立程序：REST + SSE + 单个内存令牌，默认只监听 127.0.0.1，转发到 `homenet __rpcd call`；不在任何 IPK 中，随 Release 单独发布 | 已发布（Release 附件） || 只读体检与辅助脚本 | `homenet doctor`（内存/OOM、fw3/fw4 WAN 端口边界、Fake-IP/DNS 等）；`homenet backup` / `audit` / `diag` 调用随包安装的 bash 脚本 | 已发布 · 1.0.0-4 |
| 运行环境检测 | `homenet doctor --env`（含内核 `-t` 能力探测，可用内存低于 48 MiB 时跳过）和每次 `sync` 结束时，只读检测 OpenClash、内核版本与能力、依赖、防火墙、空间与内存，结果缓存到 `/tmp/homenet/envcheck.json`。`status` 只读取该缓存并以 `env` 字段返回，LuCI 概览显示“运行环境”卡片 | 已发布 · 1.0.0-15 |
| `pull-vps` / `export` | 通过受限 SSH 拉取 VPS 参数并回填 v3 `secrets.yaml`；导出单文件 OpenClash YAML（v3 路径） | 已发布 · 1.0.0-4 |

## 运行环境要求

| 项 | 要求 |
|---|---|
| OpenWrt | 包定义面向 21.02、23.05、24.10。CI 在 OpenWrt 23.05.5 x86_64 rootfs 中完成真实安装测试 |
| 架构（`homenet`） | `aarch64_cortex-a53`、`aarch64_cortex-a53_neon-vfpv4`（OpenWrt 23.05 的 IPQ53xx 机型，如部分 GL.iNet 型号）、`aarch64_generic`、`x86_64`（由 CI 构建）。不提供 armv7 / mipsel 版本 |
| 架构（`luci-app-homenet`） | `all` |
| IPK 依赖 | `homenet`：`bash`；`luci-app-homenet`：`luci-base`、`rpcd`、`homenet`；`homenet-web`：`uhttpd`、`uhttpd-mod-ubus`、`rpcd`、`homenet` |
| OpenClash | 必需。默认路径为 `/etc/openclash`，服务脚本为 `/etc/init.d/openclash` |
| Mihomo（Meta）内核 | 必需。默认路径为 `/etc/openclash/core/clash_meta`，最低版本 v1.19.2；部分协议要求更高（例如 AnyTLS 需 v1.19.34，Trojan 入站需 v1.19.3）。`sync` 时内核版本不足会拒绝编译 |
| curl | 探活与 Nezha 调用会用到；它不在 IPK 的 `Depends` 中，需要系统里已经装有 |
| 路由器上**不需要** | Python、Node.js、Ruby |
| 自行构建 | Go 1.24（见 [go.mod](go.mod)）、POSIX `sh`、`tar`、`gzip` |

## 快速开始

### 1. 构建 IPK

每个正式版本的预编译 IPK（附 `sha256sums`）可在 [GitHub Releases](https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest) 下载，下载后可直接跳到第 2 步。也可以自行构建，下面的命令与 CI 的构建方式一致：

```sh
# homenet：以 arm64 为例（x86_64 使用 GOARCH=amd64 GOAMD64=v1）
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
  -ldflags="-s -w" -o ./homenet-arm64 ./cmd/homenet
sh packaging/homenet/build-ipk.sh aarch64_cortex-a53 ./homenet-arm64 ./ipk

# luci-app-homenet 与 homenet-web（与架构无关）
sh luci-app-homenet/build-ipk.sh ./ipk
sh homenet-web/build-ipk.sh ./ipk
```

构建 IPK 需要 GNU tar（busybox tar 会直接报错退出）；设置 `SOURCE_DATE_EPOCH` 可得到可复现的构建结果（未设置时取最后一次提交的时间）。

### 2. 安装

把下载的 IPK（或自行构建时 `./ipk` 中的文件）复制到路由器。当前正式版本 v1.5.0 推荐同时安装后端、独立控制台和 LuCI 状态卡片：

```sh
opkg update            # 用于从软件源解析 bash 依赖
opkg install ./homenet_1.0.0-35_aarch64_cortex-a53.ipk \
  ./homenet-web_1.0.0-8_all.ipk \
  ./luci-app-homenet_1.0.0-24_all.ipk
```

`homenet` 按路由器架构选择 `homenet_1.0.0-35_<arch>.ipk`（`aarch64_cortex-a53` / `aarch64_cortex-a53_neon-vfpv4` / `aarch64_generic` / `x86_64`，以路由器 `opkg print-architecture` 的输出为准）。`luci-app-homenet` 安装后会清理 LuCI 缓存并重载 rpcd。

- `homenet`：后端（必需）。
- `homenet-web`：完整控制台（推荐），浏览器打开 `http://<路由器 LAN 地址>:8090/`；端口与开关见 [docs/homenet-web.md](docs/homenet-web.md)。
- `luci-app-homenet`：LuCI 中的状态卡片与“打开 HomeNet 控制台”入口（可选）。不装 `homenet-web` 时只显示基本状态和安装提示。

### 3. 第一条命令

```sh
homenet help            # 查看五大核心命令
homenet help v4         # 查看 v4 子命令
homenet doctor          # 只读体检，不修改任何内容
homenet doctor --env    # 只读运行环境检测（输出 JSON），并刷新 LuCI“运行环境”卡片
```

**v3 流程**（`/etc/homenet/intent.json` 不存在时）：

```sh
homenet init            # 生成或补全 /etc/openclash/sec_providers/secrets.yaml（目录 700、文件 600）
homenet sync --dry-run  # 预演
homenet sync            # 渲染并通过内核 -t 预检，只写入暂存区
homenet apply           # 事务化发布；失败时自动回滚
```

**v4 流程**：

```sh
homenet intent import-v3 --dry-run   # 预览从 v3 导入的计划（只列出引用名与类型）
homenet intent import-v3             # 生成 /etc/homenet/secrets.yaml 与 intent.json
homenet intent validate              # 校验意图
homenet sync                         # 编译 → 不变量检查 → 生成暂存代际 g4-…
homenet apply                        # 发布当前暂存代际（也可加 --generation <id>）
```

### 4. LuCI 入口

**服务 → HomeNet**（路径 `admin/services/homenet`）：v1.3.0（`luci-app-homenet` 1.0.0-20 起）为运行总览（状态卡片与“打开 HomeNet 控制台”入口）和安全审计与快照，完整控制台由 `homenet-web` 提供（其 ACL 组为 `homenet-web` / `-diag` / `-admin`，方法划分相同，另加 `session.access` / `session.destroy`）；v1.2.0 及更早版本另有 LuCI 内的“HomeNet 控制台”。具体能看到哪些页面、能执行哪些操作，取决于账号被授予的 rpcd ACL 组：

| ACL 组 | 权限 |
|---|---|
| `luci-app-homenet` | 只读：状态、审计、快照、任务状态、意图与凭据元数据、Nezha 状态；1.0.0-20 起另可读取 `homenet_web` 的 UCI 配置（入口端口） |
| `luci-app-homenet-diag` | 发起探活任务、Nezha 拉取任务 |
| `luci-app-homenet-admin` | sync / apply / rollback 任务、意图与凭据写入、入站轮换与导出、Nezha 导入、VPS 部署 |

## 升级指南

- **升级包**：直接用 `opkg install` 安装新版本 IPK 即可，**不需要也不应该**加任何 `--force-*` 参数。依赖解析或校验失败时，应先排查原因。
- **sysupgrade**：`homenet` 安装了 `/lib/upgrade/keep.d/homenet`，系统升级时会保留 `/etc/homenet/`（v4 意图、凭据库和 Nezha 缓存）。
- **v3→v4 迁移**：
  1. 先运行 `homenet intent import-v3 --dry-run` 查看计划，以及 `retained_in_v3` 中仍留在 v3 的字段（例如 Gist 规则源、高风险域名）。
  2. 运行 `homenet intent import-v3`。如果 v4 文件已存在，它会拒绝覆盖。
  3. 依次运行 `homenet sync` 和 `homenet apply`。首次 apply 会尝试复用 v3 订阅缓存作为种子。
  4. 原有 v3 `secrets.yaml` 不会被删除。
  5. IPv6 行为变化：v4 默认 `general.ipv6: true`，会同时开启 OpenClash 的 IPv6 透明代理（UCI `ipv6_enable`）和 AAAA 解析（`ipv6_dns`）；v3 会把两者都强制为 0。不需要 IPv6 时，在意图中设置 `general.ipv6: false`。
- **回到 v3**：v4 模式只由 `intent.json` 是否存在决定。把 `/etc/homenet/intent.json` 移走后，下一次 `sync` / `apply` 就会走 v3 路径。
- **回滚配置**：运行 `homenet rollback` 恢复最近一次快照，或用 `homenet rollback <快照文件名>` 指定快照。如果上次 apply 留有未完成事务（`pending` / `tx-state.json`），必须先执行 rollback，才能再次 apply。

## 安全与备份

| 主题 | 做法 |
|---|---|
| 快照位置 | `/root/openclash_backups/openclash-backup-<时间>-<pid>-<8hex>.tar.gz`，附带 `.sha256`，权限 600。默认保留 2 份（`KEEP_SNAPSHOTS`）。快照只包含白名单内的受管文件，不会写入 `/tmp` |
| 自动回滚 | apply 的任一阶段失败、探活失败，或收到 SIGINT/SIGTERM，都会恢复快照并重载服务 |
| 凭据权限 | 配置目录（`/etc/homenet`、`sec_providers`、Nezha 缓存）为 `0700`，凭据文件为 `0600`，均以原子方式写入，并拒绝软链 |
| 不在命令行传递秘密 | 命令行参数会出现在进程列表和 shell 历史里，所以不要把秘密写在参数中。凭据请通过 LuCI 控制台写入（`secret_set` 的参数经 rpcd 标准输入传给后端）；`homenet vps deploy` 的部署 PAT 只从标准输入读取；调用 Nezha 时，令牌通过 curl 的标准输入配置（`-K -`）传递 |
| 输出脱敏 | 读方法与 CLI 输出都要经过脱敏校验，校验不通过就拒绝打印。`secret list` 只显示元数据 |
| 监听收窄 | v3 模板默认让管理 API 只绑定本机回环（`127.0.0.1:9090`）并强制认证；v4 入站监听器的 `public` 模式只能使用加密协议，并且要经过三段隔离 |
| 防火墙 | 本工具从不修改防火墙，需要放行的 WAN 端口请手动配置 |
| 仓库规范 | 严禁提交真实公网 IP、UUID、REALITY 密钥或 ShortID、订阅链接、面板密码、个人域名或 GitHub PAT，模板一律使用 `<INPUT_...>` 占位符；[.gitignore](.gitignore) 与 [validate.yml](.github/workflows/validate.yml) 会双重拦截。详见 [SECURITY.md](SECURITY.md) |

## 仓库目录与边界

| 路径 | 内容 |
|---|---|
| [cmd/homenet](cmd/homenet) | 二进制入口 |
| [internal/](internal) | `surface`（CLI 与 rpcd 分发、输出约束）、`txn`（事务引擎）、`policy`（v3 渲染、校验、快照）、`compiler`（v4 编译器）、`intent`、`vault`、`inbound`、`nezha`、`runtime`（探活与审计）、`task`、`platform`、`redact` |
| [packaging/homenet](packaging/homenet) | `homenet` IPK 的 Makefile、`build-ipk.sh` 与 `keep.d` |
| [luci-app-homenet/](luci-app-homenet/README.md) | LuCI 插件（JS 视图、Lua 控制器、ACL、菜单） |
| [openclash/](openclash/README.md) | `secrets.example.yaml`、`OpenClash-v3.1.2-Final.example.yaml`、v4 骨架 `HomeNet-v4.skeleton.yaml` 等模板 |
| [backup/](backup/README.md) | `backup-manager.sh`，以及快照与回滚规范 |
| [security/](security/README.md) | `security-audit.sh` 等 |
| [network/](network/README.md) | `net-diag.sh`，以及路由与链路排障 |
| [vps/](vps) | `deploy-node.sh`：只在 VPS 上运行；导出格式见 [docs/nezha-export.md](docs/nezha-export.md) |
| [scripts/](scripts/README.md) | CI 门禁与 rootfs 冒烟脚本 |
| [tests/](tests) | Python、JS 与 UI 测试 |
| [docs/](docs/ROADMAP.md) | 路线图、格式说明、已修复问题的历史记录（当前版本的已知问题见 [CHANGELOG.md](CHANGELOG.md)） |

边界说明：README 与 `docs/` 不会打进任何 IPK；路由器上只安装 Makefile 中列出的文件。

## 分支与贡献规范

- `main` 是审核主线，`dev` 是开发分支。所有改动都以 PR 形式提交到 `dev`，不要直接推送到 `main` 或 `dev`。
- 提交前确认 CI 全部通过（Go 测试、Python/JS 测试、OpenWrt rootfs 安装测试、敏感信息扫描）。
- 文本文件统一使用 UTF-8（无 BOM）和 LF 换行。
- 更新记录与当前版本（v1.5.0）的已知问题见 [CHANGELOG.md](CHANGELOG.md)，路线图见 [docs/ROADMAP.md](docs/ROADMAP.md)。

## 许可证

GPL-3.0-or-later，见 [LICENSE](LICENSE)。

## 致谢

本项目依赖或对接以下开源项目。列出它们仅表示感谢，不代表这些项目为本项目背书，也不代表双方存在合作关系。

**运行时依赖与集成**

- [OpenWrt](https://openwrt.org/)：目标系统，以及 [rpcd](https://github.com/openwrt/rpcd) 和 ubus。
- [LuCI](https://github.com/openwrt/luci)：Web 管理界面框架。
- [OpenClash](https://github.com/vernesong/OpenClash)：被管理的代理客户端。
- [Mihomo（Clash.Meta）](https://github.com/MetaCubeX/mihomo)：代理内核。
- [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)：v4 规则集来源。
- [Nezha 哪吒监控](https://github.com/nezhahq/nezha)：VPS 只读同步与一键部署所对接的面板（V2 MCP 接口）。
- [Xray-core](https://github.com/XTLS/Xray-core)：一键部署在 VPS 上安装的服务端。
- [Go](https://go.dev/) 与 [go-yaml](https://github.com/yaml/go-yaml)（`go.yaml.in/yaml/v3`）：`homenet` 的实现语言与唯一外部模块。
- [GNU Bash](https://www.gnu.org/software/bash/)、[curl](https://curl.se/)：辅助脚本与网络调用。

**设计灵感**

- 感谢 [@hamster1963](https://github.com/hamster1963) 的 [nezha-dash](https://github.com/hamster1963/nezha-dash) 为 luci-app-homenet 的极简卡片式仪表盘提供视觉灵感。luci-app-homenet 以纯 CSS 与原生 JavaScript 独立实现，未复用上游任何源代码或素材。
