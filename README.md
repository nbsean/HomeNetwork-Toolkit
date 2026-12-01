# HomeNetwork-Toolkit · 个人声明式家庭网络运维工具箱

面向 OpenWrt 家庭网络的声明式运维工具箱，采用 **“结构化单一数据源（`secrets.yaml`）+ 五命令统一入口（`homenet`）”** 架构，服务于低内存 OpenWrt 路由器（如 378 MiB RAM）上的 OpenClash，以及中转服务 / Secret Gist 私有规则拉取。

## 统一运维入口（`homenet`）

```bash
# 无参进入交互式菜单
./homenet

# 五大核心语义化子命令（全部支持 --dry-run 预演模式）
./homenet init [--non-interactive] [--dry-run]   # 初始化 sec_providers(700) 与增量补全 secrets.yaml(600)
./homenet sync [--dry-run]                       # 拉取 Gist/私库高风险规则 -> 渲染配置 -> 内核 -t 预检
./homenet apply [--dry-run]                      # 备份至 /root/openclash_backups/ -> 清 cache.db -> 切换 UCI 并探活（失败自动回滚）
./homenet doctor [--dry-run]                     # 一键只读体检（内存/OOM、fw3/fw4 WAN 端口边界、Fake-IP/DNS、双模节点、.mrs 规则集）
./homenet rollback [backup_file] [--dry-run]     # 恢复最近（或指定）快照并重载网络与 OpenClash
```

## 仓库目录与边界

- `homenet`：统一声明式五命令入口（支持子命令直通与交互菜单），自 PR-G4 起为单一静态 Go 二进制（源码 [cmd/homenet](cmd/homenet) 与 [internal/](internal)，打包见 [packaging/homenet](packaging/homenet)，安装为 `/usr/bin/homenet`）。
- [openclash/](openclash/README.md)：`secrets.example.yaml` 单一数据源模板、`OpenClash-v3.1.2-Final.example.yaml`（含 20 组二进制 `.mrs` 规则集）（渲染、校验与快照引擎已并入 Go 二进制 `internal/policy`）。
- [backup/](backup/README.md)：`/root/openclash_backups/` 与 `/root/vps-backups/` 时间戳快照及自动回滚规范（严禁写 `/tmp`）。
- [network/](network/README.md)：底层路由、MTU/UDP 与链路排障预留目录。
- [docs/ROADMAP.md](docs/ROADMAP.md)：迭代路线图。

## 路由器最小运行时依赖（OpenWrt）

- `homenet` 为静态链接的 Go 二进制（`CGO_ENABLED=0`），通过 `homenet` IPK 安装，路由器上**无需 Python 3 或 Ruby**。
- `homenet backup|audit|diag` 调用随包安装的 `backup-manager.sh`、`security-audit.sh`、`net-diag.sh`，因此 IPK 依赖 `bash`（`Depends: bash`）。

## 安全与分支规范

- 仓库内严禁提交真实公网 IPv4/IPv6、UUID、REALITY 公私钥/ShortID、订阅链接、面板密码、个人专属域名或 GitHub PAT，所有模板统一使用 `<INPUT_...>` 占位符。
- 路由器本地单一数据源隔离存放于 `/etc/openclash/sec_providers/secrets.yaml`（目录 `700`、文件 `600`），并由 [.gitignore](.gitignore) 与 [.github/workflows/validate.yml](.github/workflows/validate.yml) 双重拦截。
- `main` 为审核主线，`dev` 为开发分支。详见 [SECURITY.md](SECURITY.md)。
- 许可证：GPL-3.0-or-later，见 [LICENSE](LICENSE)。

## 致谢

- 感谢 [@hamster1963](https://github.com/hamster1963) 的 [nezha-dash](https://github.com/hamster1963/nezha-dash) 为 luci-app-homenet 的极简卡片式仪表盘提供视觉灵感。luci-app-homenet 以纯 CSS 与原生 JavaScript 独立实现，未复用上游任何源代码或素材。
