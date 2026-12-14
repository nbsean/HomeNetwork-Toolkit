<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 旧版迁移与恢复

仅在迁移旧节点、处理无清单备份或降级时使用本页。常规安装和升级请见[快速上手](./getting-started.md)。

## 升级或退回早期 4.x

- **从 4.0.x 或 4.1.x 升级**。先保存可信的升级前备份，妥善保管凭据。一起升级主程序、Web 和 LuCI 包，刷新控制台。旧配置不需要补填服务清单。首次升级后重新同步，检查预览和断联策略再生效。旧的待生效编号不再使用。如已安装专用接口接管包，请一并升级，核验设备授权后重新导出客户端配置。
- **需要退回 4.0.x 时**。旧版不认识新增的 `service_routes` 字段。先在新版把服务出口全部恢复默认并保存，确认该字段已移除，或恢复升级前配套的意图与凭据备份。不要把含有新字段的配置直接交给旧版。

## 从 3.x 迁移 VPS 节点

源码的 `scripts/` 目录提供 `compat-router.sh` 和 `compat-vps.py`。将前者复制到路由器，用 `sh compat-router.sh` 逐个调用 `homenet backup verify`。输出区分已验证清单、缺少清单的旧快照和验证失败的快照。保留旧归档和最后一个能恢复它的版本，在正常系统上创建新基线并演练恢复。旧文件名本身不能判断格式。

- 升级前用 v3.0.3 核对旧版一键部署节点及其已接管记录。先建好替代节点，验证路由器能连通，再用旧版本清理旧节点。仍有旧记录时，新管理器会停止并提示迁移。
- 从 v3.0.3 升级前，请处理尚未完成的证书验证。升级后执行一次新版脚本的 `install-timer`，将每日续期切换到新版。

### 共享端口前置

先确认所有能管理这台 VPS 的路由器均报告 `node_manager directory_mount_capable`。旧管理器下一次执行节点操作可能重建单文件挂载。

在每台 VPS 上复制本版本的 `scripts/compat-vps.py`，先运行：

```sh
python3 compat-vps.py check
```

`front file` 表示旧单文件挂载，`front directory` 表示目录挂载。旧一键部署记录只报告文件名，须逐个确认是否仍在使用。离线 VPS 应登记为「未检查」。路由器快照和 VPS 盘点均不会识别外部脚本是否仍省略 RPC 的 `generation_id`，需要另外核对调用方。检查返回 2 表示有未确认项，执行错误也应按未检查处理。

对正在运行的标准 HomeNet 单文件前置，在维护窗口使用 [v3.0.3 的迁移脚本](https://github.com/nbsean/HomeNetwork-Toolkit/blob/v3.0.3/scripts/compat-vps.py)。把它保存为 `compat-vps-3.0.3.py`，然后执行：

```sh
sudo python3 compat-vps-3.0.3.py migrate-front
python3 compat-vps.py check
```

工具取得节点管理锁，核对 HomeNet 标签、实际挂载、固定镜像和配置文件，保留原容器并用同一镜像启动目录挂载的新容器。两代 Nginx 通过原配置的 `reuseport` 短暂共同监听，检查新 worker 和配置成功后才停止旧容器。Docker 给旧连接最多 30 秒退出，长连接可能需要重连。新实例启动失败会恢复旧容器名；若执行中断，用同一命令重试，中间状态由旧容器 ID 核对。迁移后再次运行会检查当前实例并退出。用已有客户端核对代理认证和转发，再记录盘点结果。

### 证书和定时任务

- `deploy-node.sh --remove vless-ws-tls` 与 `--uninstall` 会停止、禁用并删除 `homenet-acme-renew.{timer,service}`、状态文件和已安装的 `acme-renew.sh`，**保留**已签发的证书与私钥。
- 需要连证书一起删除时加 `--purge-tls`（只能与 `--remove vless-ws-tls` 或 `--uninstall` 同用）：删除状态文件记录的域名及已部署配置使用的默认证书对，`tls/` 目录为空时一并删除。
- ACME 客户端本身及其账户不受影响；需要时请按客户端文档自行注销与卸载。防火墙从不改动。
- `/etc/homenet-xray/acme.env`（管理员自己创建、存放 DNS API 凭据的文件）**不会**被 `--remove`、`--uninstall` 或 `--purge-tls` 删除，因此 `--uninstall` 后 `/etc/homenet-xray` 目录也会保留。确认没有其他节点和续期任务使用这些凭据后，再单独处理该文件并在 DNS 服务商处吊销对应令牌。

## 无清单备份的文件取回

v3.0.3 的 `backup verify` 可以识别这类备份，正式回滚命令要求有清单。需要取回旧文件时，在断网的一次性 Linux 环境使用 v1.6.0 的 homenet，保留归档及同名 `.sha256` 原件。将副本放在私有目录，只向新建的空目录写入。下面的两次调用分别检查和提取，输出可能包含本地文件名，请留在本机。

```sh
set -eu
umask 077
backup_dir=/work/backup-copy
archive="$backup_dir/openclash-backup-example.tar.gz"  # 替换为实际副本
dest=$(mktemp -d)
./homenet-v1.6.0 __engine safe-restore "$backup_dir" "$archive" "$dest" --dry-run
./homenet-v1.6.0 __engine safe-restore "$backup_dir" "$archive" "$dest"
```

取回后按需核对和迁移文件。无清单备份无法证明当时的完整系统状态。已验证的 v1.6.0 源码提交为 `9d7ef8f66c6d89d43478c1df3c16216621b04593`。
