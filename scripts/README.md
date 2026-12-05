<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 通用脚本

CI 与发布用的辅助脚本，以及一个路由器上手动运行的脚本：

- `bootstrap-openclash.sh`：干净 OpenWrt（21.02 / fw3 及以上 / fw4）上检查并安装 OpenClash 依赖，默认只检查（`--check`）。只用于干净环境，GL.iNet 固件上拒绝（`--force` 可越过），其中一款厂商衍生固件机型上永远拒绝。见 [docs/bootstrap-openclash.md](../docs/bootstrap-openclash.md)。

---

本文档以 GPL-3.0-or-later 授权发布。
