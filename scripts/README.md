<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 通用脚本

CI、发布与路由器端辅助脚本：

- `install-openwrt.sh` 在路由器上识别架构，解析正式版本，核对 `sha256sums` 后调用 `opkg install`。支持 `--dry-run`、`--version`、`--no-luci`、`--proxy` 和 `--with-access`，不会向 opkg 传递 `--force-*`。
- [独立备份和离线续装](../docs/getting-started.md#独立备份和离线续装)支持 `--backup-only`、`--offline` 和 `--prepare-only`。单独执行 `--check-only` 复核本机，按需加 `--check-network` 复核 DNS 和 HTTPS。
- [受保护升级](../docs/getting-started.md#受保护升级)使用 `--protect`，可配合 `--previous` 指定已核验的旧包。请在设备外保存目标版本、组件选项、恢复目录和首次打印的摘要。中断后用明确的 `--version vX.Y.Z` 和 `--resume` 续装。同版文件损坏时，只有另行核验更高版本的完整清单摘要后，才能用 `--forward` 向前修复。
- `bootstrap-openclash.sh`：干净 OpenWrt（21.02 / fw3 及以上 / fw4）上检查并安装 OpenClash 依赖，默认只检查（`--check`）。只用于干净环境，GL.iNet 固件上拒绝（`--force` 可越过），其中一款厂商衍生固件机型上永远拒绝。见 [docs/bootstrap-openclash.md](../docs/bootstrap-openclash.md)。
- `release_notes.py` 使用版本、更新记录、文档安装示例和已审核的清单生成发布草稿，核对相对链接和标题锚点。
- `release-build.sh`：离线可复现发布构建脚本（由 `.github/workflows/release.yml` 与本地发布共用）。
- `g2-final-gates.sh` / `g3-final-gates.sh` / `size-gate.sh` / `size-limits.conf`：CI 门禁、二进制与前端体积上限统一配置。

## 可选的低峰值内核准备

仅适用于可信、已用 UPX 压缩的 Linux Mihomo 可执行文件。在有 Python 3 和 UPX 的电脑上运行。先用发布方校验和确认输入来源，或用已核实的本机内核摘要确认副本一致。不要对来源不明的文件运行解包工具。

```sh
python3 scripts/prepare-mihomo-core.py ./clash_meta ./mihomo.unpacked --sha256 "$EXPECTED_SHA256"
```

加上 `--report` 可同时输出原始文件大小、解压后大小、替换增量和两份合计字节数。磁盘还要给系统更新、缓存和临时文件留出余量，实际分配块数取决于文件系统。

脚本校验输入摘要和 UPX 完整性，在独立目录解压，检查 ELF 架构，输出新文件的 SHA-256。目标文件须不存在，文件系统要支持硬链接。脚本不安装内核，也不修改路由器配置。内核由 OpenClash 管理，HomeNet 的运行、探测和预检仍使用同一配置路径。

- 适合磁盘空间充足、启动时可用内存紧张的设备。不要把大文件长期存入路由器的内存盘。
- 先在隔离环境核对输出摘要、版本、完整配置静态检查和实际启动。保留可回退的原件。更换内核会改变摘要，原有预检缓存不会跨内核复用。
- 更新 OpenClash 内核时，重新核对文件形式和摘要。解压副本仅用于本地部署，不随 HomeNet 发包。不要把可执行文件、订阅或配置提交到仓库。

## 版本准备

先运行 `python3 scripts/release-version.py --check-browser`，核对发布脚本的 Python 3.9 语法和延迟类型注解，以及两套 Playwright 依赖、锁文件和截图镜像声明。Dependabot 将两套 UI 测试依赖和截图镜像放在同一更新组，目标为 `dev`。更新时核对两套锁文件、镜像版本和固定摘要，任何一处版本不匹配都会阻止截图构建。截图前还会核实实际载入的 Playwright 依赖链和 Chromium 版本。在已安装控制台测试依赖及配套浏览器的环境中，单独运行 `node scripts/capture-doc-screenshots.js --check-runtime` 可验证运行环境，无需生成图片。修改过控制台源码时，先运行 `node homenet-web/assets/build-offline.cjs`，再执行版本准备。该命令使用 `homenet-web/assets` 中的锁定依赖，生成离线脚本、`loader.min.js` 和 `markup.json`。

修改仓库根目录的 `VERSION` 后，运行 `python3 scripts/release-version.py --write`。准备环境需要 Python 3.9 或更高版本、Node.js 22 和 Docker。脚本同步版本引用，刷新服务关系，并通过 Docker 中固定版本的 Chromium 打开本地模拟控制台，生成总览（浅色和深色）、线路、入站和维护五张截图。首次运行需要下载镜像和锁定的测试依赖，截图阶段仅使用容器内的回环网络。

版本准备还会从本地标签选择上一正式版，按该版 ARM64 主程序大小加 32 KiB 更新 `scripts/size-limits.conf` 的预警线，硬上限不变。请先确保本地标签和主线历史完整。切换基线时默认只读取上版通用 ARM64 安装包和校验清单。已有核验产物可用 `python3 scripts/release-version.py --write --previous-build /path/to/previous`，避免重复下载。校验失败时停止更新。缺少版本历史时保留原基线。

版本准备会核对 MetaCubeX/meta-rules-dat 的 `release` 和 `meta` 发布标记，再按两个固定提交读取 geosite.dat 和实际可下载的 MRS 目录。新增服务进入“新增服务”分类。移除已支持的服务、目录截断、发布标记不一致或输入校验失败时，停止更新并保留已有文件。仅当目录或服务关系有变化时更新锁定版本。完整包含关系只记录一次，部分重叠另行记录。

版本准备会自动核对 Telegram、OpenAI、Anthropic、Gemini、YouTube、Netflix、Spotify、GitHub、Google、Apple、Microsoft 和 Steam。运行 `--write` 时，有变化的服务会列出新增和移除的完整域名及后缀数量。若上游只改域名、锁定快照未更新，表格会标明“上游预览”。加上 `--service-summary /tmp/homenet-services.md` 可在本地保存最近一次差异。没有差异或内容相同时不改写文件。

需要在「更新影响」核对个人规则时，可运行 `python3 scripts/release-version.py --service-preview changes.json --services telegram openai youtube netflix`。该命令只比较公开快照，校验锁定数据的 SHA-256，输出最多 32 个服务、每个方向至多 10 个域名示例。省略 `--services` 默认比较上面的 12 个服务。文件相同则不改写，生成失败保留旧文件。报告可在浏览器中与当前草稿对照，详见[更新影响](../docs/homenet-web.md)。

面向 `dev` 的准备 PR 在 `Verify release screenshots` 的 `services` 任务摘要中对照基线与提议的锁定快照。只展示服务名和数量，不上传域名样本或报告附件。脚本不读取路由器或个人规则。需要本地重现时，可用 `--check-services --service-base <基线目录>`。目录中保留同一基线的 `scripts/service-families.lock.json` 和 `internal/intent/service_names.txt`，脚本按校验值核对公开数据。

服务目录及包含关系同时打包到 `internal/intent/service_catalog.gz`，供主程序编译时嵌入。请将生成文件和对应源码一起提交。运行 `python3 scripts/release-version.py --check-services` 可联网复核锁定的服务关系、编译器声明的五个 Sukka 规则源和 Steam 中国规则集。离线回归可用 `python3 -m unittest discover -s tests -p 'test_service_families.py'`。

同一命令也会生成文档。只想在本地刷新文档时用 `python3 scripts/release-version.py --write-docs`，无需联网或 Docker。生成器仅写入有变化的文件，手写说明保留在 `<!-- release:... -->` 标记外。

- 安装示例使用根目录的 `VERSION`，包名、发布序号和通用架构来自各包的 `build-ipk.sh`。中英文 README、快速上手和网站使用同一版本。
- Web 权限表、接口数和契约号取自 `contracts/acl-groups.json`。会话权限单列。接口重复或权限组异常会中止生成。
- 功能首次支持的版本记在 `scripts/doc-features.json`。每项填写名称、关联接口，以及已确定的 `since` 或待发布的 `after`，两者只能选一个。新功能随下一版发布时，`after` 填当前基线。首次准备更高版本会将其改为对应的 `since`，以后不再跟随版本递增。仅为确实会随该版交付的功能添加记录，审核时将清单和文档一起核对。

## 节点列表短测

复用现有任务结果，运行 `python3 -X utf8 scripts/review-list-timing.py < pairs.jsonl`。每行为一对同目标、同环境的任务，顺序为旧版和候选版，使用 JSON 数组。每个元素只需保留任务状态中的 `action`、`state`、`result_code`、`list_stage_ms` 和 `result` 中的 `action` 与 `router_synced`。无需保留原始日志或身份信息。

脚本只汇总四个阶段，不访问面板。至少 20 对，失败、未同步和缺项使整组无效。取回阶段中位数至少降低 500 ms 且 P95 不变差才通过耗时检查。性能通过后仍需单独检查权限、摘要和旧缓存。

## 版本验收

- 版本号以 `VERSION` 为准。运行 `python3 scripts/release-version.py` 检查版本引用、已锁定的服务关系摘要和离线资源。文档截图由固定浏览器镜像和模拟数据生成。
- `go test ./internal/compiler -run TestV420RoutingSignatures` 检查十种旧配置的分流、DNS 和分组摘要。参考值来自正式版标签，不能直接用候选版结果覆盖。
- `go test ./internal/compiler -run '^$' -bench BenchmarkInspectLarge -benchmem -benchtime=3x -count=3` 输出大型规则体检耗时和分配量。已有 RPC 响应和内存上限检查仍执行。
- `python3 scripts/audit-release.py --local 目录` 检查待发布清单、校验和、包内路径、敏感文件、许可证、Web 声明及体积。体积变化以 v4.2.0 为基准。线上发布后仅核查当前标签。

---

本文档以 GPL-3.0-or-later 授权发布。
