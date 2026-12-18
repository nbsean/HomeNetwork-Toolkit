<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 自有域名证书自动续期：`vps/acme-renew.sh`

`vps/acme-renew.sh` 仅在 **VPS 侧**运行（路由器本身不执行 ACME 客户端），用于为 `vless-ws-tls` / 自有域名节点签发证书并每天自动检查续期；路由器控制台也可通过「立即续期」（`task_start_acme_renew`）远程触发同一脚本。

- 首次签发和续期都先核对证书与私钥。已登记、正在运行且使用该域名证书的宿主机节点有 70 分钟热加载时间。Docker 节点继续自行加载证书。

*English summary: `acme-renew.sh` runs on the VPS only (via systemd timer, manual CLI, or router `task_start_acme_renew`). It drives an operator-installed ACME client (acme.sh or lego), writes `/etc/homenet-xray/tls/<host>.crt|.key`, and allows 70 minutes for hot reload. The verifier restarts only affected, running managed host services that fail verification. If verification still fails, it attempts to restore the previous certificate pair when available. Docker nodes reload their own certificates. It never downloads clients, opens firewall ports, or exports ACME account keys.*

## 准备

1. **安装 ACME 客户端（自行准备）**：[acme.sh](https://github.com/acmesh-official/acme.sh)（`~/.acme.sh/acme.sh` 或 `PATH` 中）或 [lego](https://go-acme.github.io/lego/)（`PATH` 中）。脚本只检测、从不下载或更新客户端。
2. **获取脚本**：从路由器 `/usr/share/homenet/vps/acme-renew.sh` 或仓库 `vps/acme-renew.sh` 复制到 VPS。
3. **签发证书并创建节点**：
   - 推荐先在 VPS 上签发证书（DNS-01 为默认方式，例如 acme.sh 用 `dns_cf`、lego 用 `cloudflare`；80 端口可达时可用 `--method http`），装到 `/etc/homenet-xray/tls/<域名>.crt|.key`；
   - 再到控制台「维护与同步 → 节点管理」新建 `vless-ws-tls` 节点（Docker 或宿主机方式均可），主机名填同一域名；
   - 先建节点再签发也可以，首次启动会因缺证书失败，签发后重启该节点即可。

## 用法

```sh
sh acme-renew.sh issue --host <域名> [--method dns|http] [--dns-provider <插件名>] [--days N]
sh acme-renew.sh renew [--host <域名>] [--days N] [--force]
sh acme-renew.sh status
sh acme-renew.sh install-timer
```

- `issue`：为 `<域名>` 签发证书，安装到 `/etc/homenet-xray/tls/<域名>.crt`（0644）与 `.key`（0600），然后安装定时器。`--host` 仅允许小写、至少两级的域名，不能使用 IP 或含敏感词的名称。
- `renew`：幂等。只有已安装的证书**和**客户端自己保存的证书都在 N 天（默认 30）内到期时，才调用客户端续期；客户端那份更新（例如客户端自己的 cron 已续期）时不调用客户端，只把它安装上。续期得到的证书与已安装的**字节完全相同**时不重启服务。
- `renew --force`：仅供管理员手动使用，存在待核验任务时先处理该任务，其他情况未到期也立即续期（acme.sh `--renew --force`；lego 重新执行 `run`）。定时器**从不**带 `--force`：CA 对重复签发同一组域名的证书有频率限制（如 Let's Encrypt 每周 5 张），每天强制续期很快就会触发。不带 `--force` 时 acme.sh 用 `--renew`（未到期由它自己跳过），lego 用 `renew --days N`。
- `status`：只输出非机密信息（客户端、域名、验证方式、到期时间、上次结果、是否待核验、定时器是否安装）。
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

### 检查每个运行中的宿主机节点

续期先安排验证定时器，再替换证书。约 70 分钟后，脚本重新核对磁盘上的证书与私钥是否配对，再逐一核对监听进程和真实 TLS 握手返回的证书指纹。即使内存中的证书正常，磁盘上的证书与私钥不匹配时也会进入回滚检查。已加载新证书的服务继续运行，只有检查失败的服务才重启。重启后仍失败时，脚本恢复可用的上一对证书，再验证受影响的服务，并报告回滚结果。没有旧证书可恢复时会明确报错。已停用的节点保持停用。

**待核验任务可续做。** 换证前，脚本在 VPS 的私有状态目录保存到期核验时间、公开证书摘要和操作类型。重启丢失一次性定时器、节点管理繁忙或换证后进程中断时，下次每日任务或手动执行 `renew` 会先检查这条记录。未到时间只补上剩余等待时间。到时重新读取当前服务和证书，核对仍在使用同一证书的运行服务。此次操作不重复签发，也不新增后台轮询。若需要尽快处理，可以直接执行 `renew`，无需等待次日。使用 `status` 可查看待核验标记。

### 异常与特殊情况
- **客户端失败**：保留现有证书不变，状态记为 `client_failed`。
- **`renew --force` 回滚不自愈**：对未到期证书强制续期若触发 `rolled_back`，旧证书因仍在有效期内，后续定时器会判为 `not_due`；需在排查后再次手动 `renew --force`（注意 CA 频控）。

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

### 已有 VPS 如何升级

升级路由器不会直接替换 VPS 定时任务使用的脚本。已配置定时续期时，请从已核验的新版本复制 vps/acme-renew.sh 到 VPS 的独立管理目录，确认没有正在进行的签发或恢复。运行以下命令核对状态、安装新版定时脚本并核实文件一致。

~~~sh
sh acme-renew.sh status
sh acme-renew.sh install-timer
cmp acme-renew.sh /var/lib/homenet-deploy/acme-renew-v4.sh
systemctl is-enabled homenet-acme-renew.timer
~~~

手动触发路由器上的续期也会传送脚本。无需为更新脚本强制签发新证书。上次换证尚待验证时，下一次续期会先核对原任务。回滚时旧证书和私钥保留至核验完成。如果在两次文件替换之间停止，下次续期可按记录恢复并重新核对。不要手动移走待核验记录或备份。维护页显示的是上次操作结果，只有明确获得握手证据才显示通过。

### 定时任务文件

`issue` 会安装（`install-timer` 也可单独安装）：

- `homenet-acme-renew.timer`：`OnCalendar=daily`、`RandomizedDelaySec=1h`、`Persistent=true`。
- `homenet-acme-renew.service`：`Type=oneshot`、`TimeoutStartSec=30min`，执行 `/bin/sh /var/lib/homenet-deploy/acme-renew-v4.sh renew`（`issue` 会把脚本复制到这个位置）。

超时或 `systemctl stop` 时 systemd 先发 SIGTERM：脚本经退出钩子释放锁并以 143 退出。若进程被 SIGKILL 强杀，锁目录里留下的是已退出进程的 pid，下次运行（定时或手动续期）会按与清理模式相同的规则原子地接管这把失效锁，无需手动处理。

## 状态与机密

- 状态文件 `/etc/homenet-xray/acme-state.json`（0600），只含 `host`、`method`、`dns_provider`、`client`、`not_after`、`last_renew`、`last_result`，**不含任何机密**。
- ACME 账户与账户私钥留在客户端自己的目录中（如 `~/.acme.sh`、`~/.lego`），**只留在 VPS 上**：脚本从不读取、复制、导出或打印它们。证书私钥只写到上面的 0600 文件中。
- 续期与节点管理通过锁协调。若已有操作正在运行，请等待完成后再复核。
