<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 安装与快速上手

本指南带你从零完成 **HomeNetwork-Toolkit** 在 OpenWrt 路由器上的安装、接管现有配置（或全新创建）以及日常运维。

::: warning 安全边界说明
HomeNetwork-Toolkit **不是**代理内核、订阅服务或通用防火墙管理器：既不替代 OpenClash / Mihomo，也**从不修改路由器防火墙规则**（VPS 侧节点管理仅维护带 `homenet:` 标记的端口规则）。
:::

## 1. 运行环境要求

| 项 | 要求 |
|---|---|
| **OpenWrt** | 面向 21.02 / 23.05 / 24.10（CI 在 OpenWrt 23.05.5 x86_64 rootfs 完成真实安装测试） |
| **支持架构** | `aarch64_cortex-a53` · `aarch64_cortex-a53_neon-vfpv4`（IPQ53xx / 部分 GL.iNet）· `aarch64_generic` · `x86_64`（不提供 armv7 / mipsel） |
| **OpenClash & Mihomo** | 必需。`/etc/openclash` 与 `/etc/openclash/core/clash_meta`（最低 `v1.19.2`，Trojan 入站需 `v1.19.3`，AnyTLS 需 `v1.19.34`） |
| **系统工具** | 需已安装 `curl`；**不需要** Python、Node.js、Ruby 或 bash |

## 2. 安装软件包

### 方式 A：使用自动选包与校验脚本（推荐）

在路由器 SSH 中执行，自动识别 `opkg print-architecture`、自动追踪最新正式版并强制校验 `sha256sums`（绝不传递 `--force-*` 参数；优先官方源，不通自动回退 jsDelivr）：

```sh
curl -fsSL --connect-timeout 8 https://raw.githubusercontent.com/nbsean/HomeNetwork-Toolkit/main/scripts/install-openwrt.sh -o install-openwrt.sh \
  || curl -fsSL --connect-timeout 8 https://fastly.jsdelivr.net/gh/nbsean/HomeNetwork-Toolkit@main/scripts/install-openwrt.sh -o install-openwrt.sh

# 1. 预演：确认解析出的版本、架构与下载清单
sh install-openwrt.sh --dry-run

# 2. 正式安装（可选：--version v4.4.0 / --proxy openclash / --no-luci）
# 若路由器直连 GitHub 不通且本机已运行 OpenClash，脚本会自动回退走本机代理端口（支持 UCI 认证）
sh install-openwrt.sh
```

可选的 `--with-access` 用于在支持该组件的版本中额外安装专用接口接管包。脚本自动升级已安装的接管包，默认不会新增接管组件。首次使用请先阅读[接口隔离与授权说明](homenet-web.md)。

#### 受保护升级

正式安装前会检查可用内存和可写空间，按包内声明的安装体积加上 2 MiB 余量预留，不抵扣可能位于只读固件中的旧程序。先做依赖预演，安装后再核对版本、RPC、已启用的 Web 和接管状态。未通过时检查输出，不要重复强装。

升级已有设备时可加 `--protect /mnt/private`，指定管理员独占、空间充足、不会通过网络共享的持久目录。该选项会按当前设备已安装的版本取回并校验旧包，另存配置和恢复说明。恢复目录权限为 0700，可能包含私密凭据，不能上传。旧包无法核验时停止升级。若安装或后检失败，先检查恢复目录内的 RECOVER.txt，保留现场；脚本不会自动强制降级或覆盖当前配置。确认升级稳定后请妥善保存或清理恢复集。

### 方式 B：手动下载 IPK 安装

从 [GitHub Releases](https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest) 下载对应架构的 3 个 `.ipk` 与 `sha256sums`，复制到路由器校验后一次安装：

```sh
# 确认架构：opkg print-architecture（例如 aarch64_cortex-a53）
# BusyBox 的 sha256sum 不支持 --ignore-missing，先过滤出已下载的三个包再校验
ARCH=aarch64_cortex-a53
grep -E " (homenet_3\.0\.2-1_${ARCH}|homenet-web_3\.0\.2-1_all|luci-app-homenet_3\.0\.2-1_all)\.ipk$" sha256sums | sha256sum -c -
opkg install "./homenet_4.4.0-1_${ARCH}.ipk" \
  ./homenet-web_4.4.0-1_all.ipk \
  ./luci-app-homenet_4.4.0-1_all.ipk
```

- **`homenet`**（必需）：Go 静态单二进制后端（CLI + rpcd ubus 插件）。
- **`homenet-web`**（推荐）：独立完整控制台，浏览器打开 `http://<路由器 LAN 地址>:8090/`（详见 [独立控制台文档](/homenet-web)）。
- **`luci-app-homenet`**（可选）：LuCI 2 内嵌完整控制台，LuCI 1 提供状态卡片与控制台入口。

## 3. 接管现有配置或新建

安装完成后打开控制台 `http://<路由器 LAN 地址>:8090/`（或在 LuCI 2 进入 **服务 → HomeNet**）：

- **已经在用 OpenClash**：点击 **「接管现有配置」**，只读预览每一项迁移结果后一键接管（失败自动撤销，随时可恢复）；或在终端执行：
  ```sh
  homenet adopt preview                    # 只读预览并获取确认码
  homenet adopt apply --confirm <确认码>    # 备份后接管
  homenet adopt restore                    # 随时恢复接管前的原配置
  ```
- **还没有配置**：点击 **「新建配置」**，填入订阅链接后点 **「检查并生效」** 即可。

## 4. 日常运维与回滚

```sh
homenet                 # 不带参数进入交互菜单
homenet doctor          # 只读体检（内存、端口、DNS、节点、规则集、安全）
homenet sync            # 编译意图 → 不变量检查 → 生成暂存代际
homenet apply --generation "$GENERATION_ID"  # GENERATION_ID 填上一步 sync 输出的代际编号； 事务发布（仅改订阅/规则/策略组时热重载不断网）
homenet rollback        # 原子回滚到最近一次快照
homenet tidy            # 预览并清理接管引入的重复规则
```

## 5. 升级注意事项

::: danger 切勿使用 `--force-*`
升级软件包时直接执行 `opkg install` 同时升级三个包，**不要**加任何 `--force-*` 参数；若遇到依赖报错，请确认 `homenet-web`（需 `homenet >= 4.0.0`）与后端版本匹配。
:::

- **从 4.0.x 或 4.1.x 升级**。先保存可信的升级前备份，妥善保管凭据。一起升级主程序、Web 和 LuCI 包，刷新控制台。旧配置不需要补填服务清单。首次升级后重新同步，检查预览和断联策略再生效。旧的待生效编号不再使用。如已安装专用接口接管包，请一并升级，核验设备授权后重新导出客户端配置。
- **需要退回 4.0.x 时**。旧版不认识新增的 `service_routes` 字段。先在新版把服务出口全部恢复默认并保存，确认该字段已移除，或恢复升级前配套的意图与凭据备份。不要把含有新字段的配置直接交给旧版。
- **sysupgrade**：`homenet` 安装了 `/lib/upgrade/keep.d/homenet`，系统升级时会自动保留 `/etc/homenet/` 中的意图与凭据库。
- 遇到异常或需要深度排查，请参阅 [故障排查与诊断](/troubleshooting)。
