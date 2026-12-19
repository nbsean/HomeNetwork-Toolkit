<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 安装与快速上手

本指南带你从零完成 **HomeNetwork-Toolkit** 在 OpenWrt 路由器上的安装、接管现有配置（或全新创建）以及日常运维。

::: warning 安全边界说明
HomeNetwork-Toolkit 依赖 OpenClash 和 Mihomo。常规安装不改路由器防火墙。可选的 [homenet-access](./homenet-web.md#dedicated-access) 仅在确认后管理 Tailscale 出口转发。VPS 节点管理只维护自己创建的端口规则。
:::

## 1. 运行环境要求

| 项 | 要求 |
|---|---|
| **OpenWrt** | 面向 21.02 / 23.05 / 24.10（CI 在 OpenWrt 23.05.5 x86_64 rootfs 完成真实安装测试） |
| **支持架构** | `aarch64_cortex-a53` · `aarch64_cortex-a53_neon-vfpv4`（IPQ53xx / 部分 GL.iNet）· `aarch64_generic` · `x86_64`（不提供 armv7 / mipsel） |
| **OpenClash & Mihomo** | 必需。`/etc/openclash` 与 `/etc/openclash/core/clash_meta`（最低 `v1.19.2`，Trojan 入站需 `v1.19.3`，AnyTLS 需 `v1.19.34`） |
| **系统工具** | HomeNet 需要 `curl`，自身无需 Python、Node.js、Ruby 或 bash。OpenClash 另有[运行依赖](./bootstrap-openclash.md)，包括 Ruby 和 bash。 |

## 2. 安装软件包

### 方式 A：使用自动选包与校验脚本（推荐）

在路由器 SSH 中执行，自动识别 `opkg print-architecture`、自动追踪最新正式版并强制校验 `sha256sums`（绝不传递 `--force-*` 参数；优先官方源，不通自动回退 jsDelivr）：

```sh
curl -fsSL --connect-timeout 8 https://raw.githubusercontent.com/nbsean/HomeNetwork-Toolkit/main/scripts/install-openwrt.sh -o install-openwrt.sh \
  || curl -fsSL --connect-timeout 8 https://fastly.jsdelivr.net/gh/nbsean/HomeNetwork-Toolkit@main/scripts/install-openwrt.sh -o install-openwrt.sh

# 1. 预演：确认解析出的版本、架构与下载清单
sh install-openwrt.sh --dry-run

# 2. 正式安装（可选：--version v4.13.1 / --proxy openclash / --no-luci）
# 若路由器直连 GitHub 不通且本机已运行 OpenClash，脚本会自动回退走本机代理端口（支持 UCI 认证）
sh install-openwrt.sh
```

| 设备当前状态 | 升级步骤 |
| --- | --- |
| 没有接入包 | 直接升级基础组件。需要出口管理时先安装系统 Tailscale，再加 `--with-access`。 |
| 有旧 WireGuard 接入包 | 安装器会在写包前停止。先确认有独立管理通道并备份。用原版停止接管，确认不再使用旧入口后卸载旧 `homenet-access`，再升级。不要强制覆盖或删除其他隧道。 |
| 有新版接入包，未发布出口 | 安装器会同步升级。需要系统 Tailscale，无需为安装单独登录。 |
| 已发布出口 | 先核对下方保护状态，保留本地管理通道，再执行受保护升级。 |

首次使用请阅读[出口与访问权限说明](./homenet-web.md#dedicated-access)。登录并发布后仍需后台批准，最后由客户端选择出口。

已发布出口的设备请先在「外部回连」核对启动保护和转发，完成中断的操作。受保护升级会记录原出口状态的校验值。续装时若出口已改变或保护未恢复，请核对原设置。恢复包不包含 Tailscale 登录信息。回退预检会检查可选组件及其依赖，预检本身不会替换软件包。

#### 受保护升级

正式安装前会检查可用内存和可写空间，按包内声明的安装体积加上 2 MiB 余量预留，不抵扣可能位于只读固件中的旧程序。先做依赖预演，安装后再核对版本、RPC、已启用的 Web 和接管状态。升级前已运行的内核、已加载的配置和正在运行的快速恢复服务，会在安装后再次核对。受保护升级会在校验清单覆盖的恢复说明里记录这三项要求，中断续装也会核对。首次安装和原先停用的内核无需为检查而启动。未通过时保留恢复目录并检查输出，不要重复强装。

升级已有设备时可加 `--protect /mnt/private`，指定管理员独占、空间充足、不会通过网络共享的持久目录。该选项会按当前设备已安装的版本取回并校验旧包，另存配置和恢复说明。恢复目录权限为 0700，可能包含私密凭据，不能上传。旧包无法核验时停止升级。若安装或后检失败，先检查恢复目录内的 RECOVER.txt，保留现场；脚本不会自动强制降级或覆盖当前配置。确认升级稳定后请妥善保存或清理恢复集。

受保护升级被中断时，恢复目录中的 phase 提示最后尝试的步骤。安装、文件核对、服务核对和完成检查分别标记为 installing、checking-files、checking-services、verified。记录可能缺失或滞后，不能证明当前网络已连通。请先按 RECOVER.txt 核对校验和、软件版本和设备配置。

首次使用受保护升级时，请在设备外单独保存安装器打印的 `Release tag`、组件选项、恢复目录路径和 `Resume SHA256`。续装时用 `--version vX.Y.Z` 明确指定首次记录的目标版本，不能使用 `latest`。保留原来的组件选项，把 `--protect` 和 `--previous` 换成 `--resume <恢复目录绝对路径> <首次保存的摘要>`。在线续装会重新下载目标版本，离线续装需再次提供目标目录和原清单摘要。安装器会核对备份、目标清单、配置及已安装文件。已完成安装时会跳过重复安装，再核对文件和服务。无法确认原摘要时请停止操作，切勿在出错后从设备重新生成摘要。

如果版本已登记但程序文件损坏，同版本续装会停止。取得更高正式版本及其完整 `sha256sums` 文件的可信 SHA-256 后，可保留原 `--resume` 参数、指定新的 `--version` 并加 `--forward <新清单摘要>`。组件和架构必须与第一次升级相同。不要强制重装、清空配置或执行未经核实的降级。若系统本身不能启动、包管理器损坏或没有可信新版本，请保留备份并走设备救援流程。

如果当前安装的是没有线上附件的本地验收包，可同时指定 `--protect /mnt/private --previous /mnt/verified-old <清单的SHA256>`。旧包目录中应有原始 `sha256sums` 和全部已装组件对应的原始 IPK。最后一个参数填写可信构建记录中事先留存的清单摘要（64 位小写十六进制）。不要仅根据待安装机器上收到的文件推断可信摘要。安装器会核对清单、软件包摘要、包名、版本、架构、已安装文件、链接和安装脚本。任何一项不符时停止，不会改用未核实的旧包。此选项只指定恢复材料。目标包默认从发布页下载，也可用 `--offline` 指定。

安装脚本会在写入前检查包版本。若设备上已有更高的修订号，或相同版本的程序文件与下载包不同，脚本会停止并保留原安装。使用过候选包时，请核对完整版本号（含末尾修订号）并使用更高修订号的配套包。不要强制覆盖。

安装后脚本会逐项核对程序文件的 SHA-256 和 LuCI 链接目标。用户可编辑的 Web 配置不与出厂默认值比较。使用受保护升级时，还会核对备份记录中的配置摘要。应用配置失败时的自动恢复只涉及运行配置。若要退回旧程序，先确认已有旧版能读取的配置和凭据备份。

#### 独立备份和离线续装

需要离线操作时，先把安装脚本、目标版本的 `sha256sums` 原件和所需 IPK 复制到设备。升级还需要旧包及对应清单。提前从可信发布记录核实两份清单的 SHA-256，使用绝对路径，勿在传输过程中转换换行符。平台依赖须已装好。缺件或核验失败就停止，离线模式不会转到公网补包。

以下示例中的变量需按实际记录填写。`TAG` 为明确的目标标签，`OLD_SUM` 和 `NEW_SUM` 为各自完整清单的摘要。目录 `/mnt/private` 需事先建好并仅允许管理员访问。

1. **只备份**。自动选取已装的 HomeNet 组件，核对旧包并保存已有的 Web 配置、分流意图、凭据和接入配置。整机和 OpenClash 的其他配置需另行备份。仅在线备份时可省略 `--previous`，此时只取回已装版本。

   ```sh
   sh install-openwrt.sh --backup-only /mnt/private --previous /mnt/old "$OLD_SUM"
   ```

2. **准备升级**。将上一步输出的目录和 `Backup SHA256` 分别填入 `BACKUP` 和 `BACKUP_SUM`。下方命令核实新包、执行依赖预演并为本次目标创建新的恢复目录，暂不写入软件包。想立即升级时可省去 `--prepare-only`。

   ```sh
   sh install-openwrt.sh --version "$TAG" --offline /mnt/new "$NEW_SUM" \
     --protect /mnt/private --previous "$BACKUP" "$BACKUP_SUM" --prepare-only
   ```

3. **继续安装或中断后重试**。使用第二步输出的恢复目录和 `Resume SHA256`，与独立备份的摘要分开保管。再次提供相同目标、架构和组件选项。如果首次包含接入组件，中断后系统可能未将它标为已安装，此时请显式加上 `--with-access`。准备后新增、删除或更改个人配置会中止续装。安装器仅在 Web 包版本匹配且新生成的默认配置与已核验包内原件一致时接受该默认文件。所有选定组件都已完成安装且文件一致时会跳过重复写包，继续核验文件和服务。

   ```sh
   sh install-openwrt.sh --version "$TAG" --offline /mnt/new "$NEW_SUM" \
     --resume "$RECOVERY" "$RESUME_SUM"
   ```

首次安装只需 `sh install-openwrt.sh --version "$TAG" --offline /mnt/new "$NEW_SUM"`。已有配置的设备建议保留受保护升级流程。恢复集包含私密信息，请勿上传。

备份和续装都会检查配置事务。系统已有配置锁且提供 `flock` 时，安装器仅在读取配置期间短暂持有与保存操作相同的锁。缺少该命令的设备仍会检查未完成的事务、文件身份、内容摘要及归档内的实际数据。若提示正在保存，请等保存完成后重试。若提示事务未完成，先通过 HomeNet 重新读取配置，确认自动恢复完成。不要手工删除锁或事务目录。

#### 回退前只读检查

用恢复目录的绝对路径和首次保存在设备外的摘要。独立备份使用 `Backup SHA256`，受保护升级使用 `Resume SHA256`。以下命令任选一条。

```sh
sh install-openwrt.sh --check-rollback "$BACKUP" "$BACKUP_SUM"
sh install-openwrt.sh --check-rollback "$RECOVERY" "$RESUME_SUM"
```

检查全程离线，仅在临时目录写入核验数据。它会核对目录权限、清单、旧包及其架构、配置归档与当前设置，双向比对已装组件和备份清单。同版本还会核对文件、链接和维护脚本。检查结果会标出备份后增减的组件、混用版本的恢复包和无法确认的安装状态。缺包、摘要不符、配置或凭据变化、事务未完成均会返回非零状态。成功只表示恢复材料通过这些检查，仍需人工核对依赖及版本兼容性。检查不会安装、降级、恢复文件或改变续装进度。

安装、续装和回退预检都会在每个包开始校验时重新检查可用内存。低于 24 MiB 时停止，达到 24 MiB 但不足 25 MiB 时逐文件读取。达到 25 MiB 且工具支持完整分块读取和所需的归档清单格式时，先列出包内容，再顺序读取一次文件数据，逐个核对 SHA-256。大程序按 8 KiB 分块处理，不在内存中展开整个安装包。工具不支持时沿用逐文件读取。同版复核与安装后检查还会核对链接和安装维护脚本。校验失败直接停止，不会改用另一种方式跳过错误。

回退路由器程序前，如有中断的 VPS 节点操作，请先用当前版本在对应 VPS 上[完成恢复](./vps-nodes.md#操作中断后怎么办)。本机的离线检查不会连接 VPS。

旧版程序可能无法读取带有新字段的配置。例如，v4.7.0 不能读取自定义出口组的 `fast_recovery` 字段，即使值为 `false` 也会提示风险。回退前另外保存升级后新增或修改的内容，确保使用相互匹配的程序、配置和凭据。不要直接用旧程序覆盖正在使用的新配置。

#### 安装后分项复核

`sh install-openwrt.sh --check-only` 只检查已装主包和 RPC 的版本、内核运行、配置加载以及已开启的控制台页面。安装完成与业务网络可用分别报告。内核未运行或未确认加载时，单独复核会返回非零状态。

需要公网验证时，单独运行 `sh install-openwrt.sh --check-only --check-network`。它按当前策略查询一次 www.youtube.com 的 IPv4 地址，并经现有代理尝试一次 HTTPS 请求，分别报告 DNS 和 HTTP 204。缓存可能影响 DNS 观察，一次成功只代表这条测试请求可用。失败或内存保护触发时不会更改策略、自动降级或持续重试。

### 方式 B：手动下载 IPK 安装

从 [GitHub Releases](https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest) 下载同一版本的主程序、Web、LuCI 和 `sha256sums`，放在路由器的同一个空目录。先运行 `opkg print-architecture`，再将示例中的 `ARCH` 改成设备支持的架构。以下命令会逐个核对文件名和校验和，缺项、重复或不匹配时停止安装。

<!-- release:install -->

```sh
(
  set -eu
  ARCH=aarch64_cortex-a53
  set -- "homenet_4.13.1-1_${ARCH}.ipk" homenet-web_4.13.1-1_all.ipk luci-app-homenet_4.13.1-1_all.ipk
  for pkg do
    hash=$(awk -v name="$pkg" '$2 == name { n++; h=$1 } END { if (n != 1) exit 1; print h }' sha256sums)
    printf '%s  %s\n' "$hash" "$pkg" | sha256sum -c -
  done
  opkg install "./$1" "./$2" "./$3"
)
```

<!-- /release:install -->

- **`homenet`**（必需）：Go 静态单二进制后端（CLI + rpcd ubus 插件）。
- **`homenet-web`**（推荐）：独立完整控制台，浏览器打开 `http://<路由器 LAN 地址>:8090/`（详见 [独立控制台文档](./homenet-web.md)）。
- **`luci-app-homenet`**（可选）：LuCI 2 内嵌完整控制台，LuCI 1 提供状态卡片与控制台入口。

## 3. 接管现有配置或新建

安装完成后打开控制台 `http://<路由器 LAN 地址>:8090/`（或在 LuCI 2 进入 **服务 → HomeNet**）：

- **已经在用 OpenClash**：点击 **「接管现有配置」**，先预览再确认。切换前中止会保留原运行配置，切换后失败会尝试恢复。只有恢复检查通过才显示已恢复。若状态待核对，请保留备份和事务标记，核对运行状态后重新执行原恢复操作。也可以在终端操作。
  ```sh
  homenet adopt preview                    # 只读预览并获取确认码
  homenet adopt apply --confirm "$CONFIRM_CODE"  # 先把预览确认码填入 CONFIRM_CODE，再执行接管
  # 仅在需要撤销接管时执行 homenet adopt restore
  ```
- **还没有配置**：点击 **「新建配置」**，填入订阅链接后点 **「检查并生效」** 即可。

## 4. 日常运维与回滚

```sh
homenet                 # 不带参数进入交互菜单
homenet doctor          # 只读体检（内存、端口、DNS、节点、规则集、安全）
homenet sync            # 编译意图 → 不变量检查 → 生成暂存代际
homenet apply --generation "$GENERATION_ID"  # 先将上一步输出的代际编号赋给 GENERATION_ID
# 以下命令按需分别使用
homenet rollback --dry-run  # 预演回滚，确认后去掉 --dry-run 才会执行
homenet tidy --json         # 只预览规则整理，检查 drop_rules、drop_sets 和 kept
```

整理按实际顺序核对出口和 DNS。Web 体检与命令行使用同一套移除建议，停用项、多处引用和手动指定 DNS 的规则默认保留。手动 DNS 即使恰好等于当前出口也会保留，避免以后调整出口时改变原意。仅名称相似或来源不明的规则集也会保留。内存不足时只删除确认等效的重复规则，缺少缓存时不据此删除规则集。公开规则集链接可移出凭据库，与订阅或面板共用的凭据会保留。

命令行报告中 `index` 从 0 开始，页面上的规则编号从 1 开始。核对预览后执行 `homenet tidy --apply`，此时会重新检查当前配置，暂不改变运行线路。若期间修改过配置或更新过规则，请先重新预览。运行 `homenet sync`，将它输出的代际编号赋给 `GENERATION_ID`，再执行 `homenet apply --generation "$GENERATION_ID"`。若需同步清理凭据，配置与凭据会一起提交。

仅修改订阅或规则时，系统优先尝试热重载。若提示需要重启，请安排维护窗口，确认可以短暂断网后再给 `apply` 加 `--window`。若显示已回滚但连接仍不通，请检查节点及 DNS，详见[故障排查](./troubleshooting.md)。

## 5. 升级注意事项

::: danger 切勿使用 `--force-*`
推荐使用上文的[受保护升级](#受保护升级)。手动使用 `opkg install` 前请先检查空间和备份。一次安装同一版本的所有已用组件，遇到依赖报错时先核对包版本。
:::

- **弱网预设**下，升级到 v4.6.0 后，高质量 IP 和 AI 专用组中已勾选的「快速恢复」会开始生效。未勾选或没有该字段的组仍关闭。两组分别保留原来的回落或拒绝策略。
- 安装前备份意图和凭据，已安装接入组件时一并升级。升级后刷新控制台，重新同步并检查预览和断联策略，再确认生效。
- 迁移早期部署、降级或处理无清单备份时，请先阅读[旧版迁移与恢复](./legacy-migration.md)。
- **sysupgrade**：`homenet` 安装了 `/lib/upgrade/keep.d/homenet`，选择保留配置升级时会保留 `/etc/homenet/` 中的意图与凭据库。
- 遇到异常或需要深度排查，请参阅 [故障排查与诊断](./troubleshooting.md)。
