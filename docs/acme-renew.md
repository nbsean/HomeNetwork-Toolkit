<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 自有域名证书自动续期：`vps/acme-renew.sh`

`vps/acme-renew.sh` 仅在 **VPS 侧**运行（路由器本身不执行 ACME 客户端），用于为 `vless-ws-tls` / 自有域名节点签发证书并每天自动检查续期；路由器控制台也可通过「立即续期」（`task_start_acme_renew`）远程触发同一脚本。

- **首次签发**：写入 `/etc/homenet-xray/tls/<域名>.crt|.key`，重启宿主机旧服务（如有）并做端口与 TLS 握手校验，失败自动回滚。
- **日常续期不中断（v2.3.2 起）**：默认**不重启服务与 Docker 容器**（sing-box 立即生效，Xray 一小时内重载），约 70 分钟后由一次性定时器 `homenet-acme-verify.timer` 校验新证书是否已生效，仅在未生效时才重启。

*English summary: `acme-renew.sh` runs on the VPS only (via systemd timer, manual CLI, or router `task_start_acme_renew`). It drives an operator-installed ACME client (acme.sh or lego), writes `/etc/homenet-xray/tls/<host>.crt|.key`, and since v2.3.2 renews without restarting services/containers (verified ~70 min later by `homenet-acme-verify.timer`, with automatic rollback on failure). It never downloads clients, opens firewall ports, or exports ACME account keys.*

## 准备

1. **安装 ACME 客户端（自行准备）**：[acme.sh](https://github.com/acmesh-official/acme.sh)（`~/.acme.sh/acme.sh` 或 `PATH` 中）或 [lego](https://go-acme.github.io/lego/)（`PATH` 中）。脚本只检测、从不下载或更新客户端。
2. **获取脚本**：从路由器 `/usr/share/homenet/vps/acme-renew.sh` 或仓库 `vps/acme-renew.sh` 复制到 VPS。
3. **签发证书并创建节点**：
   - 推荐先在 VPS 上签发证书（DNS-01 为默认方式，例如 acme.sh 用 `dns_cf`、lego 用 `cloudflare`；80 端口可达时可用 `--method http`），装到 `/etc/homenet-xray/tls/<域名>.crt|.key`；
   - 再到控制台「维护与同步 → 节点管理」新建 `vless-ws-tls` 节点（Docker 或宿主机方式均可），主机名填同一域名；
   - 先建节点再签发也可以，首次启动会因缺证书失败，签发后重启该节点即可。

::: info v3.0.0 变更
旧版一键部署入口（`deploy-node.sh --protocol ...`、`homenet vps deploy`、`task_start_vps_deploy`）已退役，请统一在控制台「节点管理」新建节点；`deploy-node.sh` 仅保留 `--remove` / `--uninstall` 清理模式。
:::

## 用法

```sh
sh acme-renew.sh issue --host <域名> [--method dns|http] [--dns-provider <插件名>] [--days N]
sh acme-renew.sh renew [--host <域名>] [--days N] [--force]
sh acme-renew.sh status
sh acme-renew.sh install-timer
```

- `issue`：为 `<域名>` 签发证书，安装到 `/etc/homenet-xray/tls/<域名>.crt`（0644）与 `.key`（0600），然后安装定时器。`--host` 的规则与已退役的一键部署 `--host` 完全相同（仅小写、至少两级、不能是 IP、不含敏感词；脚本内逐字复制了 `hy2_name` 规则）。
- `renew`：幂等。只有已安装的证书**和**客户端自己保存的证书都在 N 天（默认 30）内到期时，才调用客户端续期；客户端那份更新（例如客户端自己的 cron 已续期）时不调用客户端，只把它安装上。续期得到的证书与已安装的**字节完全相同**时不重启服务。
- `renew --force`：仅供管理员手动使用，未到期也立即续期（acme.sh `--renew --force`；lego 重新执行 `run`）。定时器**从不**带 `--force`：CA 对重复签发同一组域名的证书有频率限制（如 Let's Encrypt 每周 5 张），每天强制续期很快就会触发。不带 `--force` 时 acme.sh 用 `--renew`（未到期由它自己跳过），lego 用 `renew --days N`。
- `status`：只输出非机密信息（客户端、域名、验证方式、到期时间、上次结果、定时器是否安装）。
- `install-timer`：单独（重新）安装定时器；已是最新时不做任何改动。

## DNS-01 与 HTTP-01

- **DNS-01**（默认，`--method dns --dns-provider <插件名>`）：客户端通过 DNS 服务商的 API 写入 TXT 记录。插件名是客户端自己的名字，例如 acme.sh 的 `dns_cf`、lego 的 `cloudflare`；API 凭据按客户端文档放在它自己的配置或环境变量中，也可以写进 `/etc/homenet-xray/acme.env`（定时器服务会以 `EnvironmentFile` 读取，文件由管理员自行创建并设为 0600）。脚本不接受凭据参数，也不读取或输出它们。
- **HTTP-01**（`--method http`）：客户端在 tcp/80 上临时监听（acme.sh `--standalone` / lego `--http`）。**80 端口能否从公网访问由管理员负责**：脚本从不修改防火墙，也不检查安全组。
- **域名前面有 CDN 时，通常必须用 DNS-01**：HTTP-01 的验证请求会先到 CDN，一般到不了 VPS 的 80 端口。

## 证书安装、校验与续期不重启机制

### 原子替换与配对校验
- 证书与私钥写入同目录临时文件后各自 `mv` 原子替换（路径 `/etc/homenet-xray/tls/<域名>.crt|.key`）。
- 写入前先核对证书与私钥公钥一致（不一致直接失败退出，不写文件、不重启）；需要 `openssl` 与 `timeout`。
- 若上次安装恰好在两次 `mv` 之间被中断，下次运行会自动检测到不配对并从 `.prev` 恢复（仍不配对则触发续期）。

### 续期不重启（v2.3.2 起）
- 续期得到新证书且当前服务仍在正常给出旧证书时，**不重启服务**：保留旧对为 `.<域名>.crt.prev` / `.key.prev`，并启动 70 分钟后的一次性定时器 `homenet-acme-verify.timer` 运行 `acme-renew.sh verify`：
  - **已给出新证书**（常态，全程不断连）：删除 `.prev` 并记录 `wstls.tls`，完成；
  - **仍是旧证书**：重启服务并校验端口归属（`ss -p` 匹配 `MainPID`）与本地 TLS 握手（`127.0.0.1:<端口>` 证书 DER sha256 一致）；
  - **重启后仍失败**：恢复旧证书对并再次重启，状态记为 `rolled_back` 并以非零退出。
- 首次签发（`issue`）或续期时服务未运行，仍立即重启并校验；`deploy-node.sh --remove` / `--uninstall` 会一并清理该定时器与 `.prev` 文件。

### 异常与特殊情况
- **客户端失败**：保留现有证书不变，状态记为 `client_failed`。
- **`renew --force` 回滚不自愈**：对未到期证书强制续期若触发 `rolled_back`，旧证书因仍在有效期内，后续定时器会判为 `not_due`；需在排查后再次手动 `renew --force`（注意 CA 频控）。

<details>
<summary>历史说明：旧版 deploy-node.sh 部署模式与续期并发（v3.0.0 已退役部署模式）</summary>

旧版 `deploy-node.sh` 的清理模式（`--remove` / `--uninstall`）与 `acme-renew.sh` 共用 `/var/lib/homenet-deploy/cleanup.lock`。若在极少数情况下手动并发触发旧脚本与续期定时器，不会留下损坏的证书对；续期校验失败会自动回滚到旧证书并在下次定时续期恢复。

</details>

## 路由器触发的续期

路由器管理员可在控制台点击「立即续期」或通过 rpcd 调用 `task_start_acme_renew`（admin 组）：

| 参数 | 说明 |
|---|---|
| `vps_id` | 必须在 Nezha 白名单内（否则 `E_NOT_FOUND`） |
| `host` | 可选（省略则用已签发域名）；须符合域名规则且存在于该 VPS 缓存导出的 `vless-ws-tls` 节点中 |
| `force` | 布尔值，对应 `renew --force`（仅供手动强制使用） |
| `deploy_pat` | 一次性部署令牌，经匿名管道传入任务进程，不落盘 |

- **执行流程**：与「节点管理」共用前三步——令牌预检 → 上传并校验 `acme-renew.sh` → 执行 `acme-renew.sh renew [--host '<域名>'] [--force]`。不拉取、不导入、不同步、不应用；无需 `confirm`。
- **返回结果**：成功为 `VPS_RENEW_OK`（`{renewed, not_after, fingerprint_match, fingerprint, last_result}`，其中 `fingerprint` 为服务器证书 sha256 前 16 位，`fingerprint_match=false` 表示路由器上配置的 `ca_sha256` 需更新）；失败为 `VPS_RENEW_FAILED`。
- **锁**：路由器侧持 `vps-renew.lock` + 全局 `task.lock`；VPS 侧与清理共用 `cleanup.lock`。

## 定时器

`issue` 会安装（`install-timer` 也可单独安装）：

- `homenet-acme-renew.timer`：`OnCalendar=daily`、`RandomizedDelaySec=1h`、`Persistent=true`。
- `homenet-acme-renew.service`：`Type=oneshot`、`TimeoutStartSec=30min`，执行 `/bin/sh /var/lib/homenet-deploy/acme-renew.sh renew`（`issue` 会把脚本复制到这个位置）。

超时或 `systemctl stop` 时 systemd 先发 SIGTERM：脚本经退出钩子释放锁并以 143 退出。若进程被 SIGKILL 强杀，锁目录里留下的是已退出进程的 pid，下次运行（定时器或 `deploy-node.sh` 清理）会按与清理模式相同的规则原子地接管这把失效锁，无需手动处理。

## 状态与机密

- 状态文件 `/etc/homenet-xray/acme-state.json`（0600），只含 `host`、`method`、`dns_provider`、`client`、`not_after`、`last_renew`、`last_result`，**不含任何机密**。
- ACME 账户与账户私钥留在客户端自己的目录中（如 `~/.acme.sh`、`~/.lego`），**只留在 VPS 上**：脚本从不读取、复制、导出或打印它们。证书私钥只写到上面的 0600 文件中。
- 锁：与 `deploy-node.sh` 的清理模式共用同一把锁（`/var/lib/homenet-deploy/cleanup.lock`，同样的 mkdir + pid 协议），续期与 `--remove` / `--uninstall` 不会同时进行。

## 清理

- `deploy-node.sh --remove vless-ws-tls` 与 `--uninstall` 会停止、禁用并删除 `homenet-acme-renew.{timer,service}`、状态文件和已安装的 `acme-renew.sh`，**保留**已签发的证书与私钥。
- 需要连证书一起删除时加 `--purge-tls`（只能与 `--remove vless-ws-tls` 或 `--uninstall` 同用）：删除状态文件记录的域名及已部署配置使用的默认证书对，`tls/` 目录为空时一并删除。
- ACME 客户端本身及其账户不受影响；需要时请按客户端文档自行注销与卸载。防火墙从不改动。
- `/etc/homenet-xray/acme.env`（管理员自己创建、存放 DNS API 凭据的文件）**不会**被 `--remove`、`--uninstall` 或 `--purge-tls` 删除，因此 `--uninstall` 后 `/etc/homenet-xray` 目录也会保留。不再需要时请手动删除：`rm -f /etc/homenet-xray/acme.env && rmdir /etc/homenet-xray`，并到 DNS 服务商处吊销对应的 API 令牌。
