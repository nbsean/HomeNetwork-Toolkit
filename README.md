<div align="center">

# HomeNetwork-Toolkit

**面向 OpenWrt 家庭路由器的声明式 OpenClash / Mihomo 运维工具**

[![Release](https://img.shields.io/github/v/release/nbsean/HomeNetwork-Toolkit?style=flat-square&label=Release)](https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest)
[![License](https://img.shields.io/github/license/nbsean/HomeNetwork-Toolkit?style=flat-square&color=blue)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/nbsean/HomeNetwork-Toolkit/validate.yml?branch=main&style=flat-square&label=CI)](https://github.com/nbsean/HomeNetwork-Toolkit/actions/workflows/validate.yml)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-21.02%20%7C%2023.05%20%7C%2024.10-00B5E2?style=flat-square)](https://openwrt.org/)
[![Go](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)

**简体中文** · [English](README.en.md)

[在线文档](https://nbsean.github.io/HomeNetwork-Toolkit/) · [快速安装](#快速开始) · [控制台预览](#控制台预览) · [核心能力](#核心能力) · [架构概览](#架构概览) · [升级与回滚](#升级指南) · [安全与合规](#安全与备份)

<!-- release:version -->

**v4.15.0** · [功能版本](docs/homenet-web.md#feature-versions)

<!-- /release:version -->

</div>

---

**HomeNetwork-Toolkit** 让你用**声明式意图**管理 OpenWrt 上的 OpenClash（Mihomo 内核）：只需描述想要的策略与分流，由 `homenet` 编译校验，并以**带快照、探活与自动回滚的事务方式**安全发布到路由器。

> [!IMPORTANT]
> 本项目适合在低内存 OpenWrt 路由器上自维护 OpenClash 的个人用户。它**不是**代理内核、订阅服务或通用防火墙管理器：既不替代 OpenClash / Mihomo，也**默认不修改路由器防火墙规则**。[可选接入组件](docs/homenet-web.md#dedicated-access)在确认后管理 Tailscale 出口转发（VPS 节点管理只增删自己添加的节点端口规则，包括 Docker 和宿主机节点，不碰 SSH 及其他规则）。

## ✨ 核心亮点

- **自定义线路**。直连自建节点或订阅可作一层前置。前置和出口分别选择回落或拒绝，快速恢复按需复测。

- **流媒体出口与自动恢复**。为 YouTube、Netflix 和海外流媒体单独排列落地池、订阅或地区。可选择断联回落或拒绝。真实站点探活默认关闭，按组开启。[设置流媒体策略](docs/homenet-web.md#media-exits)

- **分流诊断和批量管理**。先预览优先级变化，再决定是否开启分层匹配。可核对运行规则、实测 DNS、查看订阅增减，批量整理自建节点。[控制台操作说明](docs/homenet-web.md)

- **零手改 YAML · 声明式编译**：只维护 `intent.json` 与 `secrets.yaml`，编译前执行无环、拨号约束、敏感组隔离等不变量校验，生成带版本摘要的暂存代际。
- **按服务分流**。在「线路与分流」中为 AI 专用、高质量 IP 或自建落地池勾选服务。可保留独立例外或确认接管，域名 DNS 策略随出口更新。[操作与断联说明](docs/homenet-web.md#service-routing)
- **事务化发布 · 失败自动回滚**：`apply` 自动完成加锁 → 白名单快照（含 `.sha256`）→ 原子发布 → 探活，探活失败时尝试恢复原配置。日常修改订阅或规则优先热重载，切换期间部分连接可能需要重连。
- **独立低内存控制台 `homenet-web`**：预先打包的离线单页应用，专用 `uhttpd` 仅监听 LAN（默认端口 `8090`），路由器**无需 Python / Node.js / bash**，支持浅色/深色主题与中英双语。
- **开箱即用 · 接管或新建**：已在使用 OpenClash 可只读预览并一键接管（失败自动撤销、随时可恢复）；全新环境填入订阅链接即可直接生成可用配置。

---

<a id="控制台预览"></a>

## 🖥️ 控制台预览

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/console-overview-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/console-overview.png">
    <img alt="HomeNet 控制台总览" src="docs/assets/console-overview.png" width="92%">
  </picture>
</p>

<details>
<summary>查看更多页面截图（线路与分流 · 外部回连 · 维护与同步）</summary>
<br>
<p align="center">
  <img alt="线路与分流（上游订阅流量进度、自建节点与落地池、低频设置折叠）" src="docs/assets/console-routes.png" width="92%">
</p>
<p align="center">
  <img alt="外部回连（入站入口、客户端 YAML 与二维码导出）" src="docs/assets/console-inbound.png" width="92%">
</p>
<p align="center">
  <img alt="维护与同步（节点管理与同步、自有域名证书、快照回滚）" src="docs/assets/console-maintenance.png" width="92%">
</p>
</details>

---

<a id="快速开始"></a>

## 🚀 快速开始

### 运行环境要求

| 项 | 要求 |
|---|---|
| OpenWrt | 21.02 / 23.05 / 24.10（CI 在 OpenWrt 23.05.5 x86_64 rootfs 中完成真实安装测试） |
| 架构（`homenet`） | `aarch64_cortex-a53` · `aarch64_cortex-a53_neon-vfpv4`（IPQ53xx / 部分 GL.iNet）· `aarch64_generic` · `x86_64`（不提供 armv7 / mipsel） |
| OpenClash & Mihomo | 必需。`/etc/openclash` 与 `/etc/openclash/core/clash_meta`（最低 `v1.19.2`，Trojan 入站需 `v1.19.3`，AnyTLS 需 `v1.19.34`） |
| 系统工具 | HomeNet 通过 `curl` 探活和调用 Nezha。HomeNet 本身无需 Python、Node.js、Ruby 或 bash。OpenClash 的运行依赖请另按[初始化指南](docs/bootstrap-openclash.md)核对。 |

### 1. 下载并安装（推荐）

需要 Tailscale 管理接口时，可在「外部回连」安装同版组件。已有组件升级请加 `--with-access`。安装不会自动发布出口。

从 [GitHub Releases](https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest) 下载与你的路由器架构匹配的 IPK（附 `sha256sums` 校验），复制到路由器，按[手动安装指南](docs/getting-started.md)校验每个包后再安装。以下以 `aarch64_cortex-a53` 为例。

<!-- release:install -->

```sh
# 先在路由器确认架构
opkg print-architecture
opkg install ./homenet_4.15.0-1_aarch64_cortex-a53.ipk \
  ./homenet-web_4.15.0-1_all.ipk \
  ./luci-app-homenet_4.15.0-1_all.ipk
```

<!-- /release:install -->

> [!TIP]
> 不确定选哪个架构包？可使用 [scripts/install-openwrt.sh](scripts/install-openwrt.sh) 自动追踪最新正式版、匹配 `opkg print-architecture` 并强制校验 `sha256sums`（绝不传递 `--force-*` 参数；优先官方源，不通自动回退 jsDelivr）：
> ```sh
> curl -fsSL --connect-timeout 8 https://raw.githubusercontent.com/nbsean/HomeNetwork-Toolkit/main/scripts/install-openwrt.sh -o install-openwrt.sh \
>   || curl -fsSL --connect-timeout 8 https://fastly.jsdelivr.net/gh/nbsean/HomeNetwork-Toolkit@main/scripts/install-openwrt.sh -o install-openwrt.sh
> sh install-openwrt.sh --dry-run   # 预演：查看识别出的版本、架构与下载清单
> sh install-openwrt.sh             # 正式安装（可选：--version v4.15.0 / --proxy openclash / --no-luci；直连不通自动回退本机 OpenClash）
> ```

可选的 [Tailscale 出口管理](docs/homenet-web.md#dedicated-access)需要系统 Tailscale 和配套的 `homenet-access`。安装不会自动发布出口。已有旧 WireGuard 接入包的设备请先按[升级说明](docs/getting-started.md)处理，其他设备可直接升级基础组件。

- **`homenet`**（必需）：Go 静态单二进制后端（CLI + rpcd ubus 插件），无额外 IPK 依赖。
- **`homenet-web`**（推荐）：独立完整控制台，安装后浏览器打开 `http://<路由器 LAN 地址>:8090/`（配置见 [docs/homenet-web.md](docs/homenet-web.md)）。
- **`luci-app-homenet`**（可选）：LuCI 2 内嵌完整控制台、LuCI 1 提供状态卡片与控制台入口；安装后自动清 LuCI 缓存并重载 `rpcd`。

<details>
<summary>自行从源码构建 IPK（与 CI 逐字节可复现一致）</summary>

需要 Go 1.24+（见 [go.mod](go.mod)，正式版使用 Go 1.26.11 构建）、POSIX `sh`、GNU `tar`（busybox tar 会直接报错）和 `gzip`：

```sh
# homenet：以 arm64 为例（x86_64 将首个参数改为 amd64，打包架构改为 x86_64）
sh scripts/build-core.sh arm64 ./homenet-arm64
sh packaging/homenet/build-ipk.sh aarch64_cortex-a53 ./homenet-arm64 ./ipk

# luci-app-homenet 与 homenet-web（架构无关）
sh luci-app-homenet/build-ipk.sh ./ipk
sh homenet-web/build-ipk.sh ./ipk

# 可选的 Tailscale 接入组件，本地构建默认修订号为 0，正式发布为 1
sh packaging/homenet-access/build-ipk.sh aarch64_cortex-a53 ./ipk
```

设置 `SOURCE_DATE_EPOCH` 可获得可复现产物（默认取最近一次提交时间）。正式 Release 由 `scripts/release-build.sh` 在固定镜像 `golang:1.26.11-bookworm` 中离线构建两次并逐字节比对一致后发布。

</details>

### 2. 接管或新建配置

- **已经在用 OpenClash**：在控制台点击 **「接管现有配置」**，或在终端执行：
  ```sh
  homenet adopt preview                    # 只读预览每一项迁移结果并获取确认码
  homenet adopt apply --confirm "$CONFIRM_CODE"  # 先将预览确认码赋给 CONFIRM_CODE
  # 仅在需要撤销接管时执行 homenet adopt restore
  ```
- **全新配置**：在控制台点击 **「新建配置」**，填入订阅链接后点 **「检查并生效」** 即可。

### 3. 日常常用命令

```sh
homenet                 # 不带参数进入交互菜单
homenet doctor          # 只读体检（内存、端口、DNS、节点、规则集、数据更新、安全）
homenet doctor --env    # 运行环境与内核能力探测（JSON）
homenet sync            # 编译意图 → 不变量检查 → 生成暂存代际 g4-…
homenet apply --generation "$GENERATION_ID"  # 先将 sync 输出的代际编号赋给 GENERATION_ID
# 需要重启时，在确认维护窗口后再给 apply 加 --window
homenet rollback --dry-run  # 仅预演，确认需要回滚后再去掉 --dry-run
homenet tidy                # 仅预览。确认后用 homenet tidy --apply 写入，再同步并生效
```

---

<a id="核心能力"></a>

## 🧩 核心能力

| 领域 | 能力说明 |
|---|---|
| **按需分流** | 服务和下载分类可独立停用，流量继续匹配后续规则。域名规则默认跟随出口，也可单独选 DNS。升级原配置不会自动开启分层。详见[分流与个人例外](docs/homenet-web.md#按需启用规则)。 |
| **声明式编译与凭据隔离** | `intent.json` 零明文凭据，仅引用 `secrets.yaml`；三色 DFS 校验 I-1~I-5 不变量与 C1-C10 规则序；写入带 `.cfg.lock` 与 `base_revision` 乐观锁；`apply --generation` 检测意图/凭据漂移（`E_STALE`）；Reality 节点默认支持 `X25519MLKEM768`（可按节点开关），无标准版本号的 alpha / Smart 内核通过内存配置预检放行 |
| **事务发布、热重载与回滚** | 白名单快照（附 `.sha256`）+ pending 标记 + 探活；仅改订阅/节点/策略组/规则时经内核控制器热重载，不重启 OpenClash 与 dnsmasq；退出码明确区分成功(`0`) / 预检失败(`1`) / 已回滚(`2`) / 回滚失败(`3`) |
| **订阅状态与故障切换** | 控制台实时展示订阅在线节点数、更新时间、流量与到期预警并支持单订阅手动热更新；中转节点自动经前置组故障切换；代理全挂时内核规则集/地理数据下载自动直连 |
| **规则集与地理数据更新** | 「自定义规则集」支持添加、批量导入、停用与排序（私密链接入凭据库）；每周自动热更新 GeoIP / GeoSite 及 Smart 内核 LightGBM 模型，失败保留旧文件不循环重试 |
| **外部回连与三段隔离** | `local` / `public`（强制加密）监听器各自独立 `sub-rules`，三段隔离私网与路由器地址；支持 `inbound rotate` / `export`（不含服务端私钥） |
| **Nezha V2 与 VPS 统一节点管理** | 只读 PAT 限定 4 个封闭 MCP 工具与服务器白名单；部署任务使用单独的一次性 PAT，支持 Docker 托管（每节点独立容器、共享端口（默认 443）只读 SNI 分流、接管/编辑/还原、内核滚动升级）、宿主机方式（systemd 服务，六种协议，不需要 Docker）及已有第三方节点识别（`homenet vps discover`），详见 [docs/vps-nodes.md](docs/vps-nodes.md) |
| **多入口控制台与体检** | `homenet-web`（独立 LAN 控制台，中英双语）、`luci-app-homenet`（LuCI 1/2 双外壳）、`homenet-serve`（可选独立 REST+SSE 服务，随 Release 附件发布）；`homenet doctor` 只读体检与 Smart 改写 / DNS 跟随漂移检测 |

> 完整版本演进与历史细节请查阅 [CHANGELOG.md](CHANGELOG.md)。

---

<a id="架构概览"></a>

## 🏗️ 架构概览

```mermaid
flowchart TD
    UI1["浏览器 · homenet-web<br/>独立 uhttpd (LAN :8090)"] --> UBUS
    UI2["浏览器 · LuCI 1 / LuCI 2<br/>luci-app-homenet"] --> UBUS
    UBUS["/ubus → rpcd<br/>ACL: read / diag / admin"] --> BIN
    SSH["SSH 终端"] --> BIN["/usr/bin/homenet<br/>Go 静态单二进制 (CLI + rpcd)"]

    BIN --> ETC["/etc/homenet/<br/>intent.json + secrets.yaml<br/>→ 编译器 → 暂存代际 g4-…"]
    BIN --> ADOPT["未接管模式<br/>只读预览 / 接管 / 新建"]
    BIN --> NEZHA["Nezha V2 面板<br/>只读拉取 / VPS 节点管理"]

    ETC --> TXN["事务引擎<br/>快照 → 停服/热重载 → 发布 → 探活 → 提交/自动回滚"]
    ADOPT --> TXN
    TXN --> OC["OpenClash + Mihomo 内核 (clash_meta)"]
```

| 组件 | 说明 |
|---|---|
| `homenet` | `CGO_ENABLED=0` 静态单二进制，安装为 `/usr/bin/homenet`，经 `/usr/libexec/rpcd/homenet` 软链同时提供 rpcd ubus 后端 |
| `homenet-web` | 独立离线 SPA 控制台，专用 uhttpd 仅监听 LAN，经同源 `/ubus` 调用 rpcd，不依赖 LuCI（见 [docs/homenet-web.md](docs/homenet-web.md)） |
| `luci-app-homenet` | LuCI 1（Lua）与 LuCI 2（JS）双外壳；LuCI 2 内嵌完整控制台，LuCI 1 提供状态卡片与独立控制台入口 |
| 接口契约 | 契约 4：所有 ubus / CLI JSON 统一 `envelope`（`code` / `detail_code`），详见 [contracts/](contracts/README.md)；`homenet-web` 依赖 `homenet (>= 4.0.0)`，`luci-app-homenet` 依赖 `homenet (>= 4.0.0)` |
| 托管判定 | 依据 `/etc/homenet/intent.json`（可用 `HOMENET_ETC` 覆盖）：不存在即「未接管」，`sync` / `apply` 拒绝写入，引导走接管或新建 |

<details>
<summary>查看 rpcd ACL 权限分组与仓库目录结构</summary>

#### rpcd ACL 分组（`luci-app-homenet` / `homenet-web` 同构）

| ACL 组 | 权限 |
|---|---|
| `luci-app-homenet` / `homenet-web` | 只读：状态、审计、快照、任务状态、意图与凭据元数据、Nezha 状态、`homenet_web` 端口配置（`homenet-web` 另含 `session.access` / `session.destroy`） |
| `*-diag` | 探活、Nezha 拉取、数据刷新和订阅更新 |
| `*-admin` | sync / apply / rollback 任务、意图与凭据写入、入站轮换与导出、Nezha 导入、VPS 节点管理 |

#### 仓库目录与边界

| 路径 | 内容 |
|---|---|
| [cmd/](cmd) | 主程序、独立服务和可选接入组件的入口 |
| [internal/](internal) | `surface`、`txn`、`policy`、`compiler`、`intent`、`vault`、`inbound`、`nezha`、`runtime`、`task`、`platform`、`redact`、`serve` |
| [contracts/](contracts/README.md) | 契约 4 JSON Schema、ubus 方法清单与 ACL 组定义 |
| [homenet-web/](homenet-web/NOTICE.md) | 独立离线控制台源码、打包脚本与 UI 测试 |
| [luci-app-homenet/](luci-app-homenet/README.md) | LuCI 1 / LuCI 2 插件外壳与打包脚本 |
| [packaging/homenet](packaging/homenet) | `homenet` IPK Makefile、`build-ipk.sh` 与 `keep.d` |
| [openclash/](openclash/README.md) | v4 编译骨架 `HomeNet-v4.skeleton.yaml` |
| [backup/](backup/README.md) | 快照与回滚规范 |
| [security/](security/README.md) | VPS 侧 TLS 证书工具 |
| [vps/](vps) | 仅在 VPS 运行：`node-manager.sh`（统一管理 VPS 上的全部节点：Docker、宿主机、第三方，见 [docs/vps-nodes.md](docs/vps-nodes.md)）、`discover-nodes.sh`（识别已有节点）与 `acme-renew.sh`（证书续期，见 [docs/acme-renew.md](docs/acme-renew.md)） |
| [scripts/](scripts/README.md) | 发布构建、CI 门禁与 rootfs 冒烟脚本 |
| [tests/](tests) | 仓库级测试。控制台单元测试和浏览器测试见 [homenet-web/tests](homenet-web/tests) |
| [docs/](docs/index.md) | 路线图、专题文档与排障手册 |

> 边界说明：README 与 `docs/` 不会打进任何 IPK；路由器仅安装各包 Makefile 列出的文件。

</details>

---

<a id="升级指南"></a>

## 🔄 升级指南

> [!WARNING]
> 需要[独立备份或离线升级](docs/getting-started.md#独立备份和离线续装)时，可用 `--backup-only` 或 `--offline`。中断后凭首次记录的摘要续装。使用 `--check-only` 核对本机状态，按需另加 `--check-network`。
>
> 升级前建议使用[受保护升级](docs/getting-started.md#受保护升级)检查空间并保留恢复包。手动使用 `opkg install` 时请同时升级所有已用组件，**不要**使用任何 `--force-*` 参数。

- 弱网预设下，原先已为高质量 IP 或 AI 专用组勾选的快速恢复会在升级后生效。未开启的组仍关闭，回落或拒绝策略不变。

- **sysupgrade 保留配置**：`homenet` 安装了 `/lib/upgrade/keep.d/homenet`，选择保留配置升级时会保留 `/etc/homenet/`（意图、凭据库与 Nezha 缓存）。
- 先备份意图和凭据，一并升级已安装的接入组件。升级后重新同步并核对预览。详见[升级指南](docs/getting-started.md#受保护升级)。
- 推荐使用安装脚本。它会拒绝降级，并在包版本相同但程序文件不同的情况下停止。安装后还会核对程序文件和 LuCI 链接。手动安装时，`opkg` 提示已是最新并不能证明候选版已被替换。
- **配置回滚**：执行 `homenet rollback [快照文件名]` 原子恢复；若上次 `apply` 残留未完成事务（`pending` / `tx-state.json`），须先回滚后才可再次发布。

---

<a id="安全与备份"></a>

## 🛡️ 安全与备份

| 主题 | 做法 |
|---|---|
| 快照与回滚 | 存放在 `/root/openclash_backups/openclash-backup-<时间>-<pid>-<8hex>.tar.gz`（附 `.sha256`，权限 `0600`，默认保留 2 份），不写 `/tmp`；失败或收到 `SIGINT/SIGTERM` 自动回滚 |
| 凭据与脱敏 | `/etc/homenet`、`sec_providers`、Nezha 缓存为 `0700`，凭据文件 `0600` 原子写入并拒绝软链；秘密绝不经命令行参数传递，读接口与 CLI 输出强制经脱敏校验 |
| 网络边界 | `public` 入站仅允许加密协议并强制三段隔离；`homenet doctor` 检查管理 API 绑定与密钥强度；核心包不修改路由器防火墙，可选接入组件只在确认后管理出口转发（VPS 节点管理仅维护带 `homenet:` 标记的端口规则） |
| 仓库红线 | 严禁提交真实 IP、UUID、私钥、订阅链接、面板密码或 PAT；[.gitignore](.gitignore) 与 [validate.yml](.github/workflows/validate.yml) 仅辅助检查，请在提交前人工复核。详见 [SECURITY.md](SECURITY.md) |

---

## 🤝 分支与贡献

- `main` 为审核主线，`dev` 为开发分支；请以 PR 形式提交到 `dev`，勿直接推送到 `main` 或 `dev`。
- 文本文件统一 UTF-8（无 BOM）+ LF 换行；提交前请确保全部 CI 检查通过。
- 版本记录与已知问题见 [CHANGELOG.md](CHANGELOG.md)，历史记录与边界说明见 [docs/ROADMAP.md](docs/ROADMAP.md)。

---

## 📄 许可证与第三方声明

- 本项目源码按 **GPL-3.0-or-later** 许可发布，全文见 [LICENSE](LICENSE)。
- 预编译主程序 `homenet` 静态链接的 Go 标准库（BSD-3-Clause）与 `go.yaml.in/yaml/v3`（MIT AND Apache-2.0）许可与声明全文见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)（随 `homenet` 包安装至 `/usr/share/doc/homenet/`，并随 Release 附带）；`homenet-web` 许可说明见 [homenet-web/NOTICE.md](homenet-web/NOTICE.md)。

## 🙏 致谢

本项目依赖或对接以下开源项目（仅表示感谢，不代表上游背书或合作关系）：

- **运行时与生态**：[OpenWrt](https://openwrt.org/)（rpcd / ubus）、[LuCI](https://github.com/openwrt/luci)、[OpenClash](https://github.com/vernesong/OpenClash)、[Mihomo](https://github.com/MetaCubeX/mihomo)、[meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)、[Nezha 哪吒监控](https://github.com/nezhahq/nezha)、[Xray-core](https://github.com/XTLS/Xray-core)、[Go](https://go.dev/)、[go-yaml](https://github.com/yaml/go-yaml)、[GNU Bash](https://www.gnu.org/software/bash/)、[curl](https://curl.se/)。
- **视觉灵感**：感谢 [@hamster1963](https://github.com/hamster1963) 的 [nezha-dash](https://github.com/hamster1963/nezha-dash) 为卡片式仪表盘提供设计灵感；前端以纯 CSS 与原生 JavaScript 独立实现，未复用上游任何源代码或素材。
