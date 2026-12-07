<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 通用脚本

CI、发布与路由器端辅助脚本：

- `install-openwrt.sh`：路由器上运行的安装/升级辅助脚本，自动识别 `opkg print-architecture`、解析最新正式版 tag、强制校验 `sha256sums`，并调用 `opkg install`（绝不传递 `--force-*` 参数；支持 `--dry-run` / `--version` / `--no-luci`）。
- `bootstrap-openclash.sh`：干净 OpenWrt（21.02 / fw3 及以上 / fw4）上检查并安装 OpenClash 依赖，默认只检查（`--check`）。只用于干净环境，GL.iNet 固件上拒绝（`--force` 可越过），其中一款厂商衍生固件机型上永远拒绝。见 [docs/bootstrap-openclash.md](../docs/bootstrap-openclash.md)。
- `release-build.sh`：离线可复现发布构建脚本（由 `.github/workflows/release.yml` 与本地发布共用）。
- `g2-final-gates.sh` / `g3-final-gates.sh` / `size-gate.sh` / `size-limits.conf`：CI 门禁、二进制与前端体积上限统一配置。

---

本文档以 GPL-3.0-or-later 授权发布。
