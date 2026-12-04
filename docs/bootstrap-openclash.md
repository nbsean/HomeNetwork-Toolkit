<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 干净环境初始化：`scripts/bootstrap-openclash.sh`

`scripts/bootstrap-openclash.sh` 在路由器上运行，用于在**刚刷好的干净 OpenWrt**（21.02 / fw3 及更高版本 / fw4）上检查并安装 HomeNetwork Toolkit 所需的 OpenClash 依赖。脚本为 POSIX sh，可在 BusyBox ash 下运行，`shellcheck -s sh` 无告警。它不随 IPK 安装，需要时手动复制到路由器上执行。

> **只用于干净环境。** 已经在用的路由器（尤其是厂商定制固件）不要运行它。脚本检测到 GL.iNet 固件时直接拒绝（`--force` 可越过）。GL.iNet **GL-BE3600** 的厂商固件（OpenWrt 兼容衍生版）不在支持范围内：脚本在该型号上**无论任何参数都拒绝**。设备型号从 `/tmp/sysinfo/board_name`、`/tmp/sysinfo/model`、`/proc/device-tree/model` 与 `/etc/board.json` 的 `model.id` / `model.name` 中任一来源识别，任何一个来源出现 BE3600 即拒绝；所有来源都读不到时视为型号未知，同样拒绝（`--force` 可越过）。

## 用法

```sh
sh bootstrap-openclash.sh                # 等同 --check：只报告，不改任何东西
sh bootstrap-openclash.sh --apply        # 只安装缺失的依赖
sh bootstrap-openclash.sh --apply \
  --openclash-ipk /tmp/luci-app-openclash_<版本>_all.ipk \
  --openclash-sha256 <64 位小写十六进制>
```

默认模式是 `--check`（演练）：识别防火墙（`/sbin/fw4` → fw4，`/sbin/fw3` → fw3）、包管理器（`apk` 或 `opkg`）以及缺失的包，最后打印摘要；不调用包管理器，不写任何文件。

## 检查与安装的依赖

与 `homenet doctor --env`（`internal/runtime/envcheck.go`）检查的依赖一致，外加当前防火墙对应的 TPROXY 模块：

| 包 | 用途 |
|---|---|
| `bash`、`curl`、`ca-bundle` | `homenet` 的 IPK 依赖与探活、Nezha 调用 |
| `ip-full`、`jsonfilter`、`kmod-tun`、`unzip`、`ruby`、`ruby-yaml`、`dnsmasq-full` | OpenClash 运行依赖 |
| `kmod-nft-tproxy`（fw4）或 `iptables-mod-tproxy`（fw3） | 透明代理模块 |

`luci-app-openclash` 和 Mihomo 内核只**报告**是否存在。

## 安全保证

- **不自行下载任何东西。** 依赖只通过包管理器从已配置的软件源安装，且要求软件源签名校验处于开启状态（`opkg.conf` 中有 `option check_signature`，或 `apk` 有 `/etc/apk/keys`），否则 `--apply` 拒绝执行；不传任何 `--force-*` 参数，不删除任何包。
- **OpenClash IPK 按 sha256 固定。** 只接受本地文件 `--openclash-ipk`（绝对路径）且其 sha256 必须等于 `--openclash-sha256`，不符即失败且不安装。Mihomo 内核从不下载。
- **不改用户配置。** 不修改防火墙区域、网络配置或已有的 OpenClash 配置：`--apply` 前后对 `/etc/config/{firewall,network,openclash,dhcp}` 与 `/etc/openclash/config/` 下的文件做 sha256 快照，原先存在的文件只要有任何变化就报错退出（软件包在原本不存在的位置创建默认配置除外）。
- **不替换 dnsmasq。** 已装 `dnsmasq` 时把 `dnsmasq-full` 报告为 `action_required`，由管理员手动替换（替换需要先删除正在提供 DNS 的软件包）。
- **幂等。** 依赖已齐全时 `--apply` 什么也不装，输出 `dependencies already installed`。
- OpenWrt 早于 21.02、找不到 `/etc/openwrt_release`、或没有 fw3 / fw4 时拒绝执行（`--check` 仍会报告防火墙为 `none`）。

## 测试

`tests/test_bootstrap_openclash.py` 在临时根目录（`HOMENET_BOOTSTRAP_ROOT`）中用桩 `opkg` / `apk` 运行脚本，覆盖：默认 `--check` 零改动、fw3 / fw4 识别、`--apply` 幂等且不改受保护配置、受保护配置被改动时报错、不替换 dnsmasq、签名校验关闭时拒绝、IPK sha256 固定、GL.iNet / GL-BE3600 拒绝（每个型号来源分别覆盖）、型号未知时拒绝、`apk` 路径、参数错误与旧版本拒绝。尚未在真实路由器上运行；同一组测试另在 BusyBox ash（PATH 中只有 BusyBox applet）下跑通。
