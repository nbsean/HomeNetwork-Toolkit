<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 自有域名证书自动续期：`vps/acme-renew.sh`

v1.3 B3c 起，`vless-ws-tls` 节点使用的自有域名证书可以在 VPS 上由 `acme-renew.sh` 签发并每天检查续期；路由器控制台也已提供「立即续期」（`task_start_acme_renew`）触发同一脚本。脚本只在 VPS 上运行，路由器本身不执行 ACME 客户端。首次签发后会重启宿主机的 `homenet-xray-wstls.service` 并检查；之后的续期（v2.3.2 起）**不重启**：Xray 每小时会重新读取证书文件，所以续期只安装新证书，并在约 70 分钟后由一次性定时器 `homenet-acme-verify.timer` 运行 `acme-renew.sh verify` 检查服务给出的是否已是新证书；不是的话才重启，仍不行就恢复旧证书。引用该证书的 Docker 节点容器（v2.3.0 起）也不重启：sing-box 立即、Xray 在一小时内换用新证书。

*English summary: `acme-renew.sh` runs on the VPS only (via its systemd timer, manual invocation, or the router's `task_start_acme_renew` task). It drives an ACME client that the operator installed (acme.sh or lego), writes the pair to `/etc/homenet-xray/tls/<host>.crt|.key`, on the first issue restarts `homenet-xray-wstls.service`, verifies port ownership and the TLS handshake, and restores the previous pair if that fails. From v2.3.2 a renewal restarts nothing: the unit and any Docker node containers using that certificate load the new pair themselves (sing-box at once, Xray within an hour); a one-shot `homenet-acme-verify.timer` about 70 minutes later checks that the unit serves the new certificate, restarts it only if it does not, and restores the previous pair if the restart fails too. It never downloads a client, never opens firewall ports and never exports ACME account keys.*

## 准备

1. 证书与节点两种顺序都可以，但现在只有一条可行的执行路径：
   - **先签发**：在 VPS 上运行 `sh acme-renew.sh issue --host <域名> --method dns --dns-provider <插件名>`（DNS 是默认方式，必须给出客户端的 DNS 插件名，例如 acme.sh 的 `dns_cf`、lego 的 `cloudflare`；有 80 端口可用时也可以改用 `--method http`，那时不需要 provider），证书装到 `/etc/homenet-xray/tls/<域名>.crt|.key`；
   - 然后到控制台「节点管理」新建 `vless-ws-tls` 节点，主机名填同一个域名（Docker 或宿主机方式均可），节点会用这份证书对外服务；
   - 也可以先建节点再签发证书，但节点首次启动会因为没有证书而失败，签发后需重新启动该节点。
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

## 与节点的关系

- 证书写入 `/etc/homenet-xray/tls/<域名>.crt`（0644）与 `.key`（0600）。Docker 节点的整个 `tls/` 目录只读挂载，宿主机节点由服务直接读取；对端内核在启动时读取证书，**续期只替换文件，不重启服务**。续期后的新证书在节点下一次合法重载（例如升级内核）时生效，不需要也不应该为此重启。
- 安装时先写同目录临时文件，再 `mv` 原子替换。证书与私钥各自原子替换，两次 `mv` 之间极短窗口内可能不配对；脚本下次运行先检查配对，不配对时从 `.prev` 恢复上一对，成功安装后删除 `.prev`。只有中断安装才会留下 `.prev`。
- 配对检查：客户端交出的证书公钥与私钥公钥不一致，或私钥带口令时，拒绝安装（非零退出，不写文件、不改状态）。
- 客户端失败：已安装的证书不变，状态记为 `client_failed`。
- `status` 报告磁盘上证书链（leaf-first）的 sha256 与证书/私钥配对结果：`certificate_sha256`、`certificate_key_pair: match|mismatch`。
- **不再重启、不再延迟校验**：历史版本的 `verify` 一次性定时器已不需要；`verify` 子命令保留为兼容入口（清理历史版本留下的 `homenet-acme-verify.{timer,service}`，不重启任何服务，返回 0）。
- `renew --force` 对未到期证书也只是安装客户端现有的新证书；没有回滚路径，因此不存在「强制续期后回滚导致不再自愈」的问题。

## 与节点管理并发

续期只替换证书文件，不重启服务；节点管理任务（新建、编辑、删除、接管、还原、升级、共享端口）可能同时进行。最坏情况是刚创建或刚接管的节点在启动时读到旧证书，下一次重载即可；不会留下损坏的证书对。节点删停不会自动删除已签发的证书与私钥。定时器每日运行一次、随机延迟最多 1 小时；建议避开手动操作窗口。

## 路由器触发的续期

路由器管理员可在 LuCI 或通过 rpcd 调用 `task_start_acme_renew`（admin 组）触发一次续期：

- 参数（闭集）：`vps_id`（必须在 Nezha 白名单中，否则 `E_NOT_FOUND`）、`host`（可选；省略时用已签发的域名；必须符合域名规则，且是该 VPS 缓存导出中 `vless-ws-tls` 节点的 `host`，否则 `E_VALIDATION`，路径 `host`）、`force`（布尔，即 `renew --force`，仅供手动使用）、`deploy_pat`（一次性部署令牌，经管道传给任务进程，从不写入任务文件）。**没有 `confirm`**：续期不破坏现有配置（新证书对不完整时保留旧证书对）。
- 过程与节点管理任务相同：令牌权限预检、上传本脚本（sha256 校验）到 `/var/lib/homenet-deploy/acme-renew.sh`、执行固定命令 `acme-renew.sh renew [--host '<域名>'] [--force]`。不拉取、不导入、不同步、不应用。
- 结果 `VPS_RENEW_OK`，`result` 为 `{renewed, not_after, fingerprint_match, fingerprint, last_result}`：`fingerprint` 是已安装证书链第一张（服务器证书）sha256 的前 16 位十六进制；`fingerprint_match` 表示路由器上该域名的 `vless-ws-tls` 节点所设的 `ca_sha256` 是否都在新证书链中（`null` = 没有节点设置 `ca_sha256`；`false` = 该节点在重新设置指纹前握手会失败）。失败为 `VPS_RENEW_FAILED`。
- 锁：任务进程持有自己的 `vps-renew.lock`，与节点管理的 `vps-nodes.lock`、识别的 `vps-discover.lock` 互不相同；所有任务仍共用 `task.lock`（同一时间只运行一个任务）。VPS 上续期继续使用 `/var/lib/homenet-deploy/cleanup.lock`（历史路径，v4.0.0 起只由续期持有），与 `status` 读取互不阻塞。

## 定时器

`issue` 会安装（`install-timer` 也可单独安装）：

- `homenet-acme-renew.timer`：`OnCalendar=daily`、`RandomizedDelaySec=1h`、`Persistent=true`。
- `homenet-acme-renew.service`：`Type=oneshot`、`TimeoutStartSec=30min`，执行 `/bin/sh /var/lib/homenet-deploy/acme-renew.sh renew`（`issue` 会把脚本复制到这个位置）。

超时或 `systemctl stop` 时 systemd 先发 SIGTERM：脚本经退出钩子释放锁并以 143 退出。若进程被 SIGKILL 强杀，锁目录里留下的是已退出进程的 pid，下次运行（定时器或路由器触发）会按同样的规则原子地接管这把失效锁，无需手动处理。

## 状态与机密

- 状态文件 `/etc/homenet-xray/acme-state.json`（0600），只含 `host`、`method`、`dns_provider`、`client`、`not_after`、`last_renew`、`last_result`，**不含任何机密**。
- ACME 账户与账户私钥留在客户端自己的目录中（如 `~/.acme.sh`、`~/.lego`），**只留在 VPS 上**：脚本从不读取、复制、导出或打印它们。证书私钥只写到上面的 0600 文件中。
- 锁：续期持有 `/var/lib/homenet-deploy/cleanup.lock`（mkdir + pid 协议，历史路径保留）；`status` 只读且不取锁。

## 清理

- 续期定时器、状态文件与已安装的 `acme-renew.sh` 由节点管理统一维护；删除或停用节点不会自动删除已签发的证书与私钥。
- `/etc/homenet-xray/acme.env`（管理员自己创建、存放 DNS API 凭据的文件）不会被任何自动操作删除；不再需要时手动删除并到 DNS 服务商吊销对应令牌。
- ACME 客户端本身及其账户不受影响；需要时按客户端文档自行注销与卸载。防火墙从不改动。
