<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 通用脚本

CI、发布与路由器端辅助脚本：

- `install-openwrt.sh`：路由器上运行的安装/升级辅助脚本，自动识别 `opkg print-architecture`、解析最新正式版 tag、强制校验 `sha256sums`，并调用 `opkg install`（绝不传递 `--force-*` 参数；支持 `--dry-run` / `--version` / `--no-luci`）。
- `bootstrap-openclash.sh`：干净 OpenWrt（21.02 / fw3 及以上 / fw4）上检查并安装 OpenClash 依赖，默认只检查（`--check`）。只用于干净环境，GL.iNet 固件上拒绝（`--force` 可越过），其中一款厂商衍生固件机型上永远拒绝。见 [docs/bootstrap-openclash.md](../docs/bootstrap-openclash.md)。
- `release-build.sh`：离线可复现发布构建脚本（由 `.github/workflows/release.yml` 与本地发布共用）。
- `g2-final-gates.sh` / `g3-final-gates.sh` / `size-gate.sh` / `size-limits.conf`：CI 门禁、二进制与前端体积上限统一配置。

---

本文档以 GPL-3.0-or-later 授权发布。

### 可选的低峰值内核准备

仅适用于可信、已用 UPX 压缩的 Linux Mihomo 可执行文件。在有 Python 3 和 UPX 的电脑上运行。先用发布方校验和确认输入来源，或用已核实的本机内核摘要确认副本一致。不要对来源不明的文件运行解包工具。

```sh
python3 scripts/prepare-mihomo-core.py ./clash_meta ./mihomo.unpacked --sha256 "$EXPECTED_SHA256"
```

加上 `--report` 可同时输出原始文件大小、解压后大小、替换增量和两份合计字节数。磁盘还要给系统更新、缓存和临时文件留出余量，实际分配块数取决于文件系统。

脚本校验输入摘要和 UPX 完整性，在独立目录解压，检查 ELF 架构，输出新文件的 SHA-256。目标文件须不存在，文件系统要支持硬链接。脚本不安装内核，也不修改路由器配置。内核由 OpenClash 管理，HomeNet 的运行、探测和预检仍使用同一配置路径。

- 适合磁盘空间充足、启动时可用内存紧张的设备。不要把大文件长期存入路由器的内存盘。
- 先在隔离环境核对输出摘要、版本、完整配置静态检查和实际启动。保留可回退的原件。更换内核会改变摘要，原有预检缓存不会跨内核复用。
- 更新 OpenClash 内核时，重新核对文件形式和摘要。解压副本仅用于本地部署，不随 HomeNet 发包。不要把可执行文件、订阅或配置提交到仓库。

### 版本验收

- 版本号以 `VERSION` 为准。运行 `python3 scripts/release-version.py` 检查版本引用、已锁定的服务关系摘要和离线资源。文档截图由固定浏览器镜像和模拟数据生成。
- `go test ./internal/compiler -run TestV420RoutingSignatures` 检查十种旧配置的分流、DNS 和分组摘要。参考值来自正式版标签，不能直接用候选版结果覆盖。
- `go test ./internal/compiler -run '^$' -bench BenchmarkInspectLarge -benchmem -benchtime=3x -count=3` 输出大型规则体检耗时和分配量。已有 RPC 响应和内存上限检查仍执行。
- `python3 scripts/audit-release.py --local 目录` 检查待发布清单、校验和、包内路径、敏感文件、许可证、Web 声明及体积。体积变化以 v4.2.0 为基准。线上发布后仅核查当前标签。
