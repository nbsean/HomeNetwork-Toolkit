<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 自有域名证书自动续期：`vps/acme-renew.sh`

v1.3 B3c 起，`vless-ws-tls` 节点使用的自有域名证书可以在 VPS 上由 `acme-renew.sh` 签发并每天检查续期；路由器控制台也已提供「立即续期」（`task_start_acme_renew`）触发同一脚本。脚本只在 VPS 上运行，路由器本身不执行 ACME 客户端。首次签发后会重启宿主机的 `homenet-xray-wstls.service` 并检查；之后的续期（v2.3.2 起）**不重启**：Xray 每小时会重新读取证书文件，所以续期只安装新证书，并在约 70 分钟后由一次性定时器 `homenet-acme-verify.timer` 运行 `acme-renew.sh verify` 检查服务给出的是否已是新证书；不是的话才重启，仍不行就恢复旧证书。引用该证书的 Docker 节点容器（v2.3.0 起）也不重启：sing-box 立即、Xray 在一小时内换用新证书。

*English summary: `acme-renew.sh` runs on the VPS only (via its systemd timer, manual invocation, or the router's `task_start_acme_renew` task). It drives an ACME client that the operator installed (acme.sh or lego), writes the pair to `/etc/homenet-xray/tls/<host>.crt|.key`, on the first issue restarts `homenet-xray-wstls.service`, verifies port ownership and the TLS handshake, and restores the previous pair if that fails. From v2.3.2 a renewal restarts nothing: the unit and any Docker node containers using that certificate load the new pair themselves (sing-box at once, Xray within an hour); a one-shot `homenet-acme-verify.timer` about 70 minutes later checks that the unit serves the new certificate, restarts it only if it does not, and restores the previous pair if the restart fails too. It never downloads a client, never opens firewall ports and never exports ACME account keys.*

## 准备

1. 证书与节点两种顺序都可以，但现在只有一条可行的执行路径：
   - **先签发**：在 VPS 上运行 `sh acme-renew.sh issue --host <域名> --method dns --dns-provider <插件名>`（DNS 是默认方式，必须给出客户端的 DNS 插件名，例如 acme.sh 的 `dns_cf`、lego 的 `cloudflare`；有 80 端口可用时也可以改用 `--method http`，那时不需要 provider），证书装到 `/etc/homenet-xray/tls/<域名>.crt|.key`；
   - 然后到控制台「节点管理」新建 `vless-ws-tls` 节点，主机名填同一个域名（Docker 或宿主机方式均可），节点会用这份证书对外服务；
   - 也可以先建节点再签发证书，但节点首次启动会因为没有证书而失败，签发后需重新启动该节点。
   > v3.0.0：一键部署入口（`deploy-node.sh --protocol ...`、`homenet vps deploy`、`task_start_vps_deploy`）已退役，不要再用旧命令创建节点；`deploy-node.sh` 只保留 `--remove` / `--uninstall` 两个清理模式。
2. **自行安装** ACME 客户端：[acme.sh](https://github.com/acmesh-official/acme.sh)（`~/.acme.sh/acme.sh` 或在 `PATH` 中）或 [lego](https://go-acme.github.io/lego/)（在 `PATH` 中）。脚本只检测、从不下载或更新客户端；找不到时退出码非零，并给出安装提示，不改任何文件。
3. 把脚本复制到 VPS。路由器上的副本在 `/usr/share/homenet/vps/acme-renew.sh`（随 `homenet` 1.0.0-28 起的 IPK 安装），也可以直接从仓库 `vps/acme-renew.sh` 取。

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

## 与 vless-ws-tls 的关系

- 证书写入的位置正是 `deploy-node.sh` 中 `tls_cert_hook` 读取的默认路径，因此部署脚本无需任何改动；部署脚本仍只检查证书，从不创建、复制或删除。
- 安装新证书时先写到同目录的临时文件，再用 `mv` 原子替换。注意证书和私钥是**各自**原子替换，而不是作为一对：两次 `mv` 之间极短的时间内，磁盘上可能是新私钥 + 旧证书。服务只在两个文件都替换完成之后才重启，因此正在运行的服务不受影响；只有恰好在这一瞬间启动的进程可能读到不配对的文件（启动失败后重试即可）。只有当已部署的 `vless-ws-tls` 配置使用的正是这对证书、且字节发生了变化时，才重启 `homenet-xray-wstls.service`，随后执行与部署脚本相同的端口归属检查（`ss -p` 中该端口的 pid 必须等于该单元的 `MainPID`）。
- 配对与握手检查（`homenet` 1.0.0-31 起）：客户端交出的证书公钥与私钥公钥不一致时拒绝安装，以非零退出，不写文件、不重启、不改状态；重启后除端口归属检查外，还用 `timeout 5 openssl s_client` 与 `127.0.0.1:<端口>`（SNI 为该域名）握手，对端证书须与已安装证书一致（比对 DER 的 sha256，不依赖 CA 信任），不一致或握手失败按下一条处理。`openssl` 与 `timeout` 为必需工具。
- 重启失败或检查不通过：恢复旧证书对、再次重启，脚本以非零退出码结束，状态记为 `rolled_back`。
- **续期不重启（v2.3.2 起）**：续期得到新证书时，如果正在运行的服务给出的还是旧证书（即服务正常、只是还没读到新证书），就不重启：旧证书对保留为 `.<域名>.crt.prev` / `.<域名>.key.prev`，并启动一次性定时器 `homenet-acme-verify.timer`（约 70 分钟后，`OnActiveSec=70min`）。到时 `acme-renew.sh verify` 检查：
  - 服务已给出新证书：删除旧证书对，记录 `wstls.tls`，完成（这是正常情况，全程没有断连）；
  - 仍是旧证书：重启服务并做端口归属和握手检查，通过即完成；
  - 重启后仍不通过：恢复旧证书对、再次重启，状态记为 `rolled_back`，以非零退出。
  续期时服务连旧证书也没给出（例如服务没在运行），仍按原方式立即重启并检查。首次签发（`issue`）也照旧重启。
  续期后新证书最多晚约一小时生效；续期时旧证书还有约 30 天有效期，所以没有影响。`deploy-node.sh --remove` / `--uninstall` 会一并删除这个定时器和保留的旧证书对。
- 续期成功并重启后，脚本把新证书对的 sha256 写入部署脚本的 `wstls.tls`（与 `deploy-node.sh` 相同的格式），之后同一证书对的部署不会再次重启服务。
- **与部署同时运行**：见下文“部署与续期的并发”。
- 客户端失败：已安装的证书不变，状态记为 `client_failed`。
- **`renew --force` 后回滚不会自愈**：对**未到期**的证书执行 `renew --force` 时若发生上面的回滚（`rolled_back`），旧证书仍在有效期内超过 `--days`，此后定时器的 `renew` 判为未到期（`not_due`）而不再安装新证书。新签发的证书留在客户端目录中未被使用。需要时再次手动执行 `renew --force`（注意 CA 频率限制）。
- 中断的安装（证书与私钥两次 `mv` 之间被终止）：下次运行先检查已安装的证书与私钥是否配对，不配对时从 `.prev` 恢复上一对；仍不配对则视为到期并续期。

## 部署与续期的并发

`deploy-node.sh` 的部署模式与 `acme-renew.sh` 不共用锁：续期与清理模式（`--remove` / `--uninstall`）共用 `cleanup.lock`，部署模式不持这把锁。路由器一侧所有任务共用 `task.lock`，路由器触发的部署与路由器触发的续期不会同时运行；仍可能重叠的是以下几种情况：

- VPS 上的续期定时器（`homenet-acme-renew.timer`）与路由器触发的部署或前台 CLI 部署；
- 操作者在 VPS 上手动执行的 `deploy-node.sh` 与任一续期。

重叠时可能出现的结果（均不留下损坏的证书对）：

- **部署在续期“重启 → 端口归属 / 握手检查”窗口内也重启了同一单元**：续期的检查可能短暂失败，续期会恢复旧证书对、再次重启并以非零退出（`rolled_back`）。服务仍在运行，只是暂时使用旧证书；下一次定时器运行（或手动 `renew`）会重新安装新证书，可以自愈。例外见上文 `renew --force` 一条。
- **续期在部署读取证书之后、重启之前替换了证书对**：部署重启后服务加载的是新证书，部署脚本的握手检查比对的是磁盘上的当前证书，因此通过；部署写入 `wstls.tls` 的是它开始时计算的旧摘要，下一次部署会再重启一次单元（无害）。续期成功时也会更新 `wstls.tls`，以最后写入者为准。
- **部署的握手检查失败**：部署以非零退出，单元保持运行、证书对不变、不记录 `wstls.tls`；修正后重新部署即可。

避免方法：不要在续期定时器的时段内（每日一次，随机延迟最多 1 小时）手动部署；或在部署完成后手动执行一次 `renew`，确认 `last_result`。

## 路由器触发的续期

路由器管理员可在 LuCI 或通过 rpcd 调用 `task_start_acme_renew`（admin 组）触发一次续期：

- 参数（闭集）：`vps_id`（必须在 Nezha 白名单中，否则 `E_NOT_FOUND`）、`host`（可选；省略时用已签发的域名；必须符合域名规则，且是该 VPS 缓存导出中 `vless-ws-tls` 节点的 `host`，否则 `E_VALIDATION`，路径 `host`）、`force`（布尔，即 `renew --force`，仅供手动使用）、`deploy_pat`（一次性部署令牌，经管道传给任务进程，从不写入任务文件）。**没有 `confirm`**：续期不破坏现有配置（新证书对不完整时保留旧证书对）。
- 过程与「节点管理」任务相同的前三步：令牌权限预检、上传本脚本（sha256 校验）到 `/var/lib/homenet-deploy/acme-renew.sh`、执行固定命令 `acme-renew.sh renew [--host '<域名>'] [--force]`。不拉取、不导入、不同步、不应用。
- 结果 `VPS_RENEW_OK`，`result` 为 `{renewed, not_after, fingerprint_match, fingerprint, last_result}`：`fingerprint` 是已安装证书链第一张（服务器证书）sha256 的前 16 位十六进制；`fingerprint_match` 表示路由器上该域名的 `vless-ws-tls` 节点所设的 `ca_sha256` 是否都在新证书链中（`null` = 没有节点设置 `ca_sha256`；`false` = 该节点在重新设置指纹前握手会失败）。失败为 `VPS_RENEW_FAILED`。
- 锁：任务进程持有自己的 `vps-renew.lock`，与部署 / 清理的锁互不相同；所有任务仍共用 `task.lock`（同一时间只运行一个任务）。VPS 上续期与清理仍共用 `cleanup.lock`。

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
