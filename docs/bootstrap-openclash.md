<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 干净环境初始化：`scripts/bootstrap-openclash.sh`

`scripts/bootstrap-openclash.sh` 用于在**刚刷好的干净 OpenWrt**（21.02 / fw3 及更高版本 / fw4）上检查并安装 HomeNetwork-Toolkit 所需的 OpenClash 运行依赖。脚本采用纯 POSIX sh（兼容 BusyBox ash，`shellcheck -s sh` 无告警），不随 IPK 安装，需要时手动复制到路由器执行。

::: warning 仅用于干净环境
- **不要在已在运行的路由器（尤其是厂商定制固件）上执行。**
- 检测到 GL.iNet 固件时脚本默认拒绝执行（可加 `--force` 越过）。
- 不支持的特定 GL.iNet 衍生机型会**无条件拒绝**（任何参数均不可越过）。
- 型号按 `/tmp/sysinfo/board_name`、`/tmp/sysinfo/model`、`/proc/device-tree/model` 与 `/etc/board.json`（`model.id` / `model.name`）识别；任一来源命中即拒绝，全部无法读取时按未知型号拒绝（可加 `--force` 越过）。
:::

## 用法

```sh
sh bootstrap-openclash.sh                # 等同 --check：只报告，不改任何东西
sh bootstrap-openclash.sh --apply        # 只安装缺失的依赖
# 同时安装指定 IPK 时，先将文件路径和可信的 64 位小写 SHA-256 分别赋给下面两个变量
sh bootstrap-openclash.sh --apply \
  --openclash-ipk "$OPENCLASH_IPK" \
  --openclash-sha256 "$OPENCLASH_SHA256"
```

默认模式是 `--check`（演练）：识别防火墙（`/sbin/fw4` → fw4，`/sbin/fw3` → fw3）、包管理器（`apk` 或 `opkg`）以及缺失的包，最后打印摘要；不调用包管理器，不写任何文件。

## 检查与安装的依赖

与 `homenet doctor --env`（`internal/runtime/envcheck.go`）检查的依赖一致，外加当前防火墙对应的 TPROXY 模块：

| 包 | 用途 |
|---|---|
| `bash`、`curl`、`ca-bundle` | OpenClash 脚本环境及 HTTPS 访问。HomeNet 用 `curl` 探活和调用 Nezha，主包未声明额外 IPK 依赖 |
| `ip-full`、`jsonfilter`、`kmod-tun`、`unzip`、`ruby`、`ruby-yaml`、`dnsmasq-full` | OpenClash 运行依赖 |
| `kmod-nft-tproxy`（fw4）或 `iptables-mod-tproxy`（fw3） | 透明代理模块 |

默认只报告 `luci-app-openclash` 和 Mihomo 内核是否存在。指定本地 IPK 与校验和并执行 `--apply` 时可安装 OpenClash 插件。脚本不会安装或替换 Mihomo 内核。

## 安全保证

- **不自行下载任何东西。** 依赖只通过包管理器从已配置的软件源安装，且要求软件源签名校验处于开启状态（`opkg.conf` 中有 `option check_signature`，或 `apk` 有 `/etc/apk/keys`），否则 `--apply` 拒绝执行；不传任何 `--force-*` 参数，不删除任何包。
- **OpenClash IPK 按 sha256 固定。** 只接受本地文件 `--openclash-ipk`（绝对路径）且其 sha256 必须等于 `--openclash-sha256`，不符即失败且不安装。Mihomo 内核从不下载。
- **不改用户配置。** 不修改防火墙区域、网络配置或已有的 OpenClash 配置：`--apply` 前后对 `/etc/config/{firewall,network,openclash,dhcp}` 与 `/etc/openclash/config/` 下的文件做 sha256 快照，原先存在的文件只要有任何变化就报错退出（软件包在原本不存在的位置创建默认配置除外）。
- **不替换 dnsmasq。** 已装 `dnsmasq` 时把 `dnsmasq-full` 报告为 `action_required`，由管理员手动替换（替换需要先删除正在提供 DNS 的软件包）。
- **幂等。** 依赖已齐全时 `--apply` 什么也不装，输出 `dependencies already installed`。
- OpenWrt 早于 21.02、找不到 `/etc/openwrt_release`、或没有 fw3 / fw4 时拒绝执行（`--check` 仍会报告防火墙为 `none`）。

## 测试

- 自动化测试（`tests/test_bootstrap_openclash.py`）：在临时根目录（`HOMENET_BOOTSTRAP_ROOT`）下用桩 `opkg` / `apk` 覆盖：
  - 默认 `--check` 零改动、fw3 / fw4 与 `apk` / `opkg` 识别、`--apply` 幂等性；
  - 受保护配置防篡改校验、不自动替换 `dnsmasq`、软件源签名关闭拒绝、OpenClash IPK sha256 固定；
  - GL.iNet 固件与特定衍生机型拒绝规则、未知型号拒绝、旧版 OpenWrt 与非法参数拒绝。
- 同组测试已在纯 BusyBox ash 环境下跑通；**尚未在真实路由器上实机运行**。
