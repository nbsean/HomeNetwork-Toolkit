<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 自有域名证书自动续期：`vps/acme-renew.sh`

v1.3 B3c 起，`vless-ws-tls` 节点使用的自有域名证书可以在 VPS 上由 `acme-renew.sh` 签发并每天检查续期。脚本只在 VPS 上由管理员手动运行（或由它安装的 systemd 定时器运行），路由器从不执行、也不下发它。路由器侧的续期任务是后续单独的工作。

*English summary: `acme-renew.sh` runs on the VPS only. It drives an ACME client that the operator installed (acme.sh or lego), writes the pair to `/etc/homenet-xray/tls/<host>.crt|.key` (the path `deploy-node.sh` reads), restarts `homenet-xray-wstls.service` only when the bytes changed, verifies that the unit owns its port, and restores the previous pair if that fails. It never downloads a client, never opens firewall ports and never exports ACME account keys.*

## 准备

1. 先用 `deploy-node.sh --protocol vless-ws-tls ...` 部署节点（见 [vless-ws-tls.md](vless-ws-tls.md)），或者先签发证书再部署，两种顺序都可以。
2. **自行安装** ACME 客户端：[acme.sh](https://github.com/acmesh-official/acme.sh)（`~/.acme.sh/acme.sh` 或在 `PATH` 中）或 [lego](https://go-acme.github.io/lego/)（在 `PATH` 中）。脚本只检测、从不下载或更新客户端；找不到时退出码非零，并给出安装提示，不改任何文件。
3. 把脚本复制到 VPS。路由器上的副本在 `/usr/share/homenet/vps/acme-renew.sh`（随 `homenet` 1.0.0-28 IPK 安装），也可以直接从仓库 `vps/acme-renew.sh` 取。

## 用法

```sh
sh acme-renew.sh issue --host <域名> [--method dns|http] [--dns-provider <插件名>] [--days N]
sh acme-renew.sh renew [--host <域名>] [--days N]
sh acme-renew.sh status
sh acme-renew.sh install-timer
```

- `issue`：为 `<域名>` 签发证书，安装到 `/etc/homenet-xray/tls/<域名>.crt`（0644）与 `.key`（0600），然后安装定时器。`--host` 的规则与 `deploy-node.sh --host` 完全相同（仅小写、至少两级、不能是 IP、不含敏感词；脚本内逐字复制了 `hy2_name` 规则）。
- `renew`：幂等。证书在 N 天（默认 30）内到期才调用客户端续期；否则什么都不改。续期得到的证书与已安装的**字节完全相同**时也不重启服务。
- `status`：只输出非机密信息（客户端、域名、验证方式、到期时间、上次结果、定时器是否安装）。
- `install-timer`：单独（重新）安装定时器；已是最新时不做任何改动。

## DNS-01 与 HTTP-01

- **DNS-01**（默认，`--method dns --dns-provider <插件名>`）：客户端通过 DNS 服务商的 API 写入 TXT 记录。插件名是客户端自己的名字，例如 acme.sh 的 `dns_cf`、lego 的 `cloudflare`；API 凭据按客户端文档放在它自己的配置或环境变量中，也可以写进 `/etc/homenet-xray/acme.env`（定时器服务会以 `EnvironmentFile` 读取，文件由管理员自行创建并设为 0600）。脚本不接受凭据参数，也不读取或输出它们。
- **HTTP-01**（`--method http`）：客户端在 tcp/80 上临时监听（acme.sh `--standalone` / lego `--http`）。**80 端口能否从公网访问由管理员负责**：脚本从不修改防火墙，也不检查安全组。
- **域名前面有 CDN 时，通常必须用 DNS-01**：HTTP-01 的验证请求会先到 CDN，一般到不了 VPS 的 80 端口。

## 与 vless-ws-tls 的关系

- 证书写入的位置正是 `deploy-node.sh` 中 `tls_cert_hook` 读取的默认路径，因此部署脚本无需任何改动；部署脚本仍只检查证书，从不创建、复制或删除。
- 安装新证书时先写到同目录的临时文件，再用 `mv` 原子替换。只有当已部署的 `vless-ws-tls` 配置使用的正是这对证书、且字节发生了变化时，才重启 `homenet-xray-wstls.service`，随后执行与部署脚本相同的端口归属检查（`ss -p` 中该端口的 pid 必须等于该单元的 `MainPID`）。
- 重启失败或检查不通过：恢复旧证书对、再次重启，脚本以非零退出码结束，状态记为 `rolled_back`。
- 客户端失败：已安装的证书不变，状态记为 `client_failed`。

## 定时器

`issue` 会安装（`install-timer` 也可单独安装）：

- `homenet-acme-renew.timer`：`OnCalendar=daily`、`RandomizedDelaySec=1h`、`Persistent=true`。
- `homenet-acme-renew.service`：`Type=oneshot`，执行 `/bin/sh /var/lib/homenet-deploy/acme-renew.sh renew`（`issue` 会把脚本复制到这个位置）。

## 状态与机密

- 状态文件 `/etc/homenet-xray/acme-state.json`（0600），只含 `host`、`method`、`dns_provider`、`client`、`not_after`、`last_renew`、`last_result`，**不含任何机密**。
- ACME 账户与账户私钥留在客户端自己的目录中（如 `~/.acme.sh`、`~/.lego`），**只留在 VPS 上**：脚本从不读取、复制、导出或打印它们。证书私钥只写到上面的 0600 文件中。
- 锁：与 `deploy-node.sh` 的清理模式共用同一把锁（`/var/lib/homenet-deploy/cleanup.lock`，同样的 mkdir + pid 协议），续期与 `--remove` / `--uninstall` 不会同时进行。

## 清理

- `deploy-node.sh --remove vless-ws-tls` 与 `--uninstall` 会停止、禁用并删除 `homenet-acme-renew.{timer,service}`、状态文件和已安装的 `acme-renew.sh`，**保留**已签发的证书与私钥。
- 需要连证书一起删除时加 `--purge-tls`（只能与 `--remove vless-ws-tls` 或 `--uninstall` 同用）：删除状态文件记录的域名及已部署配置使用的默认证书对，`tls/` 目录为空时一并删除。
- ACME 客户端本身及其账户不受影响；需要时请按客户端文档自行注销与卸载。防火墙从不改动。
