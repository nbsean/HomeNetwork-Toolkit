<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Nezha V2 节点导出格式（homenet.node-export v1）

本文说明 VPS 侧导出文件的格式，以及路由器侧（`homenet`）如何通过 Nezha V2 MCP **只读**拉取它。路由器从不登录 VPS，也不在 VPS 上执行命令：它只调用 4 个只读工具，只读取一个固定文件。

## 1. 固定路径与权限

| 项 | 值 |
|---|---|
| VPS 侧路径 | `/etc/homenet-export/nodes.v1.json`（固定常量，不可配置；VPS 一键部署也写这个路径） |
| 文件权限 | `0600`，属主为运行 Nezha agent 的用户（agent 需能读取） |
| 上限 | 64 KiB（65,536 字节），超过即整体拒绝 |
| 编码 | UTF-8 JSON，只允许可打印 ASCII 与换行/制表符 |

前提：Nezha agent **必须允许文件读取**。agent 配置了 `disable_command_execute` 时，文件操作也一并关闭，`fs.read` 会返回错误；路由器侧此时把该 VPS 记为「未知」，并保留上一次成功拉取的缓存（LKG），不会记为离线或失败。

## 2. 文档结构

```json
{
  "schema": "homenet.node-export",
  "version": 1,
  "vps_id": 7,
  "generated_at": "2026-01-01T00:00:00Z",
  "nodes": [
    {
      "name": "jp_main",
      "region": "JP",
      "protocol": "vless-reality",
      "server": "198.51.100.10",
      "port": "443",
      "uuid": "<UUIDv4>",
      "public_key": "<43 位 base64url X25519 公钥>",
      "short_id": "0123abcd",
      "sni": "www.example.com",
      "fingerprint": "chrome",
      "flow": "xtls-rprx-vision"
    }
  ],
  "nodes_sha256": "<64 位小写十六进制>"
}
```

顶层键是闭集：恰好 `schema`、`version`、`vps_id`、`generated_at`、`nodes`、`nodes_sha256` 六个，多一个或少一个都整体拒绝。

| 字段 | 规则 |
|---|---|
| `schema` | 固定 `homenet.node-export` |
| `version` | 固定整数 `1` |
| `vps_id` | Nezha 服务器 ID，必须等于被读取的那台服务器的 ID |
| `generated_at` | 1–32 字节字符串（建议 UTC RFC 3339） |
| `nodes` | 1–16 个节点，`name` 不得重复 |
| `nodes_sha256` | 见第 3 节 |

每个节点的值都必须是非空字符串（端口也写成字符串），首尾不得有空白：

| 字段 | 规则 |
|---|---|
| `name` | `^[a-z0-9_]{1,24}$` |
| `region` | `HK` `TW` `JP` `SG` `US` `KR` `GB` `DE` 之一 |
| `protocol` | 只允许 `vless-reality`、`anytls`、`hysteria2` 或 `vless-ws-tls`（v1.3 B2） |
| 其余字段 | 与路由器 vault 的 `node` 凭据字段完全一致：`vless-reality` 需要 `server` `port` `uuid` `public_key`，可选 `short_id` `sni` `fingerprint` `flow` `mlkem`（`on` / `off`，缺省为 `on`：Xray 26.9.8 起的 REALITY 服务端要求客户端携带 X25519MLKEM768 密钥交换，需要代理内核 1.19.9 及以上；仅很老的 Xray 1.8 服务端需要 `off`）；`anytls` 需要 `server` `port` `password`，可选 `sni` `fingerprint`；`hysteria2` 需要 `server` `port` `password` `fingerprint`（证书 DER 的 SHA-256，64 位小写十六进制），可选 `sni` `up` `down`；`vless-ws-tls` 需要 `server` `port` `uuid` `host` `path`（以 `/` 开头的请求路径）`transport`（`ws` 或 `xhttp`），可选 `sni` `fingerprint`（见 [vless-ws-tls.md](vless-ws-tls.md)）。`server` 不接受带 zone 的 IPv6（如 `fe80::1%eth0`）。出现未知字段即拒绝 |

## 3. `nodes_sha256` 算法

1. 取 `nodes` 数组，每个节点是「字段名 → 字符串」的对象；
2. 序列化为**规范化 JSON**：无任何空白，对象键按字节序升序排列，数组保持原顺序，字符串按 JSON 标准转义，但 **不转义** `<`、`>`、`&`，末尾不加换行；
3. 对该 UTF-8 字节串计算 SHA-256，输出 64 位小写十六进制。

示例（Python）：

```python
import hashlib, json
canon = json.dumps(doc["nodes"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
doc["nodes_sha256"] = hashlib.sha256(canon.encode("utf-8")).hexdigest()
```

## 4. 整体拒绝的情形

以下任一情况都拒绝**整个文件**（不会部分导入），路由器保留上一次通过校验的缓存：

- 文件超过 64 KiB，或 `fs.read` 报告被截断；
- 出现私钥、ACME 或证书材料：任意位置（不区分大小写）出现 `-----begin`、`private`、`privkey`、`acme`、`certificate`、`fullchain`，或出现以 `cert` 开头的键、`key` 键；
- 节点协议不是 `vless-reality` / `anytls` / `hysteria2` / `vless-ws-tls`（1.0.0-25 及更早版本不认识 `vless-ws-tls`，会整份拒绝）；
- `nodes_sha256` 与第 3 节算法的结果不符；
- 结构不符合第 2 节（未知键、类型错误、字段格式不合法、`vps_id` 与服务器不符）；
- `fs.read` 返回的 `sha256` 与内容不符。

导出文件只应包含**客户端**参数：Reality 公钥而不是私钥，不包含服务端证书或 ACME 账户。

## 5. 路由器侧行为

- 只调用 `meta.whoami`、`server.list`、`server.get`、`fs.read`；`intent.nezha.tools` 只能在这 4 个里再收窄；
- 只读取 `intent.nezha.vps_whitelist` 中的服务器；
- 传输：`curl` 的 argv 固定为 `--proto =https --proto-redir =https --max-redirs 0 --connect-timeout 5 --max-time 15 --max-filesize 1048576 -K -`；面板地址、`Authorization: Bearer` 头和单行 JSON-RPC 请求体只经 curl 标准输入传入，不出现在命令行或环境变量中；curl 的 stderr 直接丢弃；
- 每台 VPS 的状态只有「在线 / 离线 / 未知」：只有面板 `server.list` 明确报告离线才记离线；网络、认证、解析错误、SSE 事件流应答、工具报错一律记「未知」，并保留缓存；
- `server.list` 失败时，仍对白名单内每台 VPS 继续 `fs.read`：在线状态保持「未知」，但导出文件通过校验即照常刷新缓存；
- 一次拉取的整体时间预算为 78 秒（早于 90 秒任务硬超时）；预算耗尽时整体结果稳定为 `NEZHA_UNKNOWN`（reason `pull_budget`），保留缓存；
- 缓存位于 `$HOMENET_ETC/cache/nezha/`（目录 0700，`state.json` 与 `export-<vps_id>.json` 0600，原子写，拒绝软链）；
- 拉取**永不**自动导入或发布。导入需要管理员显式执行 `nezha_import`（或 `homenet nezha import --vps <id> [--node <name>…]`）：先写 `secrets.yaml`，再写 `intent.json`；写 `intent.json` 失败时，在同一把锁内回滚刚写入的凭据。导入后仍需手动 `sync` / `apply`。
- **重复导入会覆盖**：同一 VPS 的同名节点再次导入时，`self_nodes` 中对应条目（id 由 `vps_id` 与节点名确定）与同名 vault 凭据会被整条替换，之前在这些已导入条目上做的手工修改（例如 `label`、`mode`、`via`）不会保留；其他条目不受影响。

## 6. 只读 PAT 的最小 scope 建议

在 Nezha 面板为路由器创建专用个人访问令牌（PAT）：

| 建议 | 说明 |
|---|---|
| scope 只给 `nezha:server:read` 与 `nezha:inventory:read` | `fs.read`、`server.get` 需要前者，`server.list` 需要后者；`meta.whoami` 不需要 scope |
| 限定服务器列表 | 只勾选白名单里的 VPS |
| 不给任何 `write` / `exec` / `delete` 或通配 scope | 也不要用管理员账号创建 |
| 设置过期时间，定期轮换 | 轮换后用 `secret_set` 更新 `pat_ref` 引用的凭据 |

路由器在每次拉取前调用 `meta.whoami` 检查令牌，发现以下情况会**告警但继续只读拉取**（告警以结构化字段 `warnings[{code, vps_id?}]` 出现在 `nezha_status` 与任务结果中）：

| 告警码 | 含义 |
|---|---|
| `pat_scope_excessive` | 令牌含 `write` / `exec` / `delete`、任何通配 scope，或令牌属于管理员 |
| `pat_scope_unbounded` | 令牌没有限定服务器列表 |
| `vps_not_visible` | 白名单里的某台 VPS 不在令牌的服务器列表中（带 `vps_id`） |

即使令牌权限过高，路由器在结构上也只会发出上述 4 个只读工具调用。

## 7. 一键部署（`task_start_vps_deploy`）

> v2.3.0 起控制台新建节点改用 Docker 托管（`task_start_vps_nodes`，见 [vps-nodes.md](vps-nodes.md)）；本节的宿主机安装方式保留给尚未升级的路由器与命令行，已部署的节点可在控制台接管进 Docker。

管理员组（`luci-app-homenet-admin`）独有方法，CLI 为 `homenet vps deploy [--protocol vless-reality|hysteria2|vless-ws-tls] --vps-id <id> --port <端口> [--sni <域名> --dest <主机:端口> | --host <域名> --path </路径> --transport ws|xhttp] --node-name <名> --region <区域> [--auto-import]`（一次性部署 PAT 只从标准输入读取一行；不给 `--protocol` 时为 `vless-reality`）。

- 参数闭集：`vps_id`（须在 `intent.nezha.vps_whitelist` 中）、`protocol`（`vless-reality`、`hysteria2` 或 `vless-ws-tls`）、`port`（443 或 1024–65535）、`sni` 与 `dest` 的主机部分（`vless-reality`：`^[a-zA-Z0-9.-]{3,128}$` 且为合法域名；`hysteria2`：两者都必须为空字符串，证书主机名由 VPS 生成）、`node_name`（`^[a-z0-9_]{1,24}$`）、`region`、`auto_import`（布尔）、`deploy_pat`（`^nzp_[A-Za-z0-9_-]{16,256}$`）；未知键或类型不符返回 `E_INVALID_PARAM`，值不合法返回 `E_VALIDATION`（只给字段路径，不回显值）。
- **一次性部署 PAT** 不落盘：经匿名管道交给后台任务（任务进程的 fd 4，fd 3 仍是 `task.lock`），读出后立即关闭，只出现在 curl 的标准输入配置中，用后以 `clear()` 覆写；不进入 `secrets.yaml`、任务文件、命令行、环境变量或日志。
- 部署 PAT 必须**只限定到目标这一台服务器**（`server_ids` 恰为 `[vps_id]`；为空即「不限服务器」、多台或不含目标一律拒绝），并同时具备 `nezha:server:exec` 与 `nezha:server:write`；`tools/list` 中须有 `fs.write` 与 `server.exec`。不满足时在触碰 VPS 之前失败。建议设置很短的过期时间，部署后在面板吊销。
- 「识别已有节点」还要用 `fs.read` 读回识别结果，所以它的一次性 PAT 另外还需要 `nezha:server:read`，`tools/list` 中也须有 `fs.read`（v2.3.2 起在第一步就检查，不满足时不会在 VPS 上执行任何操作）。
- 下发：`fs.write` 写 `/var/lib/homenet-deploy/deploy-node.sh`（0700，路由器上的原件为 `/usr/share/homenet/vps/deploy-node.sh`，校验回执 sha256）；执行：`server.exec` 只发送一个编译期固定的命令模板，参数全部来自上述校验过的字段并逐项单引号转义。
- VPS 侧脚本幂等：固定 Xray 版本，下载后按官方 `.dgst` 的 SHA2-256 校验，不符即退出且不安装；X25519 私钥、UUID、short id 只在 VPS 本机生成并保存在 0600 文件中；独立配置 `/etc/homenet-xray/vless-reality.json` 与独立单元 `homenet-xray-reality.service`，覆写前保留 `.bak`；最后按本文第 2、3 节写出本文第 1 节的导出文件。
- Hysteria2（`--protocol hysteria2`）：VPS 本机生成随机中性主机名（首字符为小写字母、共 8–12 位小写字母数字，再接 `.internal`；不使用、不冒充任何真实站点域名。旧版本生成的 `.local` 名称只要整组仍与封印一致就继续沿用，证书、`fingerprint` 与 `sni` 均不变，只有在没有有效封印组时（首次部署、`--remove hysteria2` 或 `--uninstall` 之后、不完整或不一致的组被替换时）才生成 `.internal` 名称），用 `xray tls cert` 签发以它为 CN/SAN 的自签证书（有效期 10 年，不依赖 openssl），用 `xray tls hash` 计算叶证书 DER 的 SHA-256 作为 `fingerprint`；`auth` 为 32 字节随机 base64url（43 位）。证书、私钥与 `auth` 保存在 `/var/lib/homenet-deploy/`（目录 0700，文件 0600），私钥与证书从不离开 VPS；配置 `/etc/homenet-xray/hysteria2.json`（Xray `hysteria` 入站 version 2、TLS `alpn ["h3"]`，freedom 出站使用默认规则），独立单元 `homenet-xray-hy2.service`（与 Reality 可并存，互不重启）。导出节点只含 `protocol` `server` `port` `password` `fingerprint` `sni`（即证书主机名）以及 `name` `region`。
- Hysteria2 证书名 `--sni`（**仅限操作员在 VPS 上手动执行**）：路由器固定发送 `--sni ''`，表示沿用任何有效的封印组（无论其名称），没有时生成随机 `.internal` 名称。操作员可手动传 `--sni <主机名>`：与封印组的 HOST 相同则沿用；不同则整组重新生成（HOST 为该名称，新证书、新 `fingerprint` 与新 `auth`，输出「replaced」，客户端需重新导入）；之后再用 `--sni ''` 部署会沿用这个自定义名称。限制：与 Go `vault.ValidDomain` 等价（总长 1–253 字节，每个标签 1–63 个 `[A-Za-z0-9-]` 字符，不以 `-` 开头或结尾，无空标签），另外要求至少两个标签、只允许小写、最后一个标签不能全是数字（拒绝 IP 字面量），且不得含私密材料相关词；任何 shell / JSON / 配置元字符、引号、空格、控制字符或非 ASCII 字节在使用前即被拒绝（非零退出码，不改任何文件）。路由器路径目前**无法**发送自定义 Hysteria2 `sni`：Go 的 `nezha.DeployRequest.Validate` 会拒绝，直到 v1.2.0 Contract v2。即使使用真实域名，证书仍是自签的，客户端仍依赖 `fingerprint` 固定；ACME 签发不在范围内。
- 幂等：两种协议都是「沿用」语义，重复部署复用已有密钥、证书与 `auth`，不自动轮换；要轮换，删除 VPS 上对应状态文件（Reality：`reality.env`；Hysteria2：`hysteria2.env`、`hy2.crt`、`hy2.key`、`hy2.ok`）后重新部署。导出文件包含本机已部署的每个协议的节点（各一个，节点名不得重复）。
- 防火墙：Hysteria2 部署只读检测本机防火墙（ufw / nft / iptables），输出一行 `homenet-deploy: firewall: ok|action_required|unknown udp/<端口>`；脚本**从不修改**防火墙，`action_required` 时需管理员自行放行该 UDP 端口。该检测只是**尽力而为**的提示，不是放行证明：
  - 看不到云厂商的安全组 / 网络 ACL，`ok` 时外部仍可能不通；
  - nft 中 input 链为 `policy accept` 但末尾有 `reject` / `drop`（firewalld 等写法），或放行规则带来源地址等限制时，可能误报 `ok`；
  - **本工具从不修改防火墙**（不调用 `ufw allow`、`nft add`、`iptables -A/-I` 等），也不添加任何私网放行规则。
- 从旧脚本升级：1.0.0-9 至 1.0.0-16 的 `deploy-vless-reality.sh` 只写 `nodes.v1.json` 与 `reality.env`。新脚本发现导出存在但没有 `node.<协议>.json` 时，先把导出中的每个节点原样写成对应协议的状态文件，再做同名检查并重建导出，所以首次部署 Hysteria2 不会丢失原有 VLESS 节点，跨协议同名仍被拒绝；导出无法解析、结构不符或 `nodes_sha256` 校验失败时报错退出，不改任何文件。只有 `reality.env` 而导出已不存在时，部署 Hysteria2 会被拒绝，需先重新部署 `--protocol vless-reality`。旧脚本文件 `/var/lib/homenet-deploy/deploy-vless-reality.sh` 会留在 VPS 上，不再被调用，可手动删除。
- Hysteria2 状态完整性：证书、私钥与 `hysteria2.env` 先在同目录的临时子目录中生成并校验，再依次切换，最后写入封印文件 `hy2.ok`（主机名、`xray tls hash` 重算的指纹、私钥与 env 的 sha256）。下次部署只沿用与封印一致的完整一组；封印缺失或不一致（例如切换中途崩溃）时整组**重新生成**并在输出中说明，从不沿用半旧状态（客户端需重新导入该节点）。
- 分享链接：`homenet nezha export --vps <id> [--node <名>…]` 打印已缓存导出中 Hysteria2 节点的分享链接（`pinSHA256=<fingerprint>`，可选 `sni`，不含 `insecure`）。官方 Hysteria 客户端对自签证书需导入证书，v2rayN 类客户端可直接使用。路由器侧 Mihomo 配置用 `fingerprint` 校验，从不输出 `skip-cert-verify`。
- 回拉：清除部署 PAT 后，用持久化的只读 PAT 按第 5 节拉回并校验；`auto_import=true` 时按 `nezha_import` 的写序导入该节点。**无论如何都不会自动 `sync` / `apply`。**
- 传输超时：`meta.whoami`、`tools/list`、`fs.write` 与回拉全部沿用第 5 节读侧 argv（`--max-time 15`）。相对原件 :116 的唯一超时例外：`server.exec` 为 170 s（远端执行超时 150 s + 余量），其余参数与读侧逐项一致。
- 时间预算：整体部署预算 270 秒（低于 300 秒任务上限并留余量）；每个阶段开始前检查剩余预算，部署后的只读回拉只拿到剩余时间（不超过它自己的 78 秒）；预算不足或耗尽时提前结束，结果为 `VPS_DEPLOY_FAILED`、reason `deploy_budget`，而不是任务超时。
- VLESS-WS-TLS（`--protocol vless-ws-tls`，v1.3 B2）：参数为 `host` `path` `transport`，没有 `sni` / `dest`；TLS 使用管理员自己的证书（不生成自签证书），清理时不删除该证书。详见 [vless-ws-tls.md](vless-ws-tls.md)。
- VPS 侧脚本在任何创建或安装动作之前先检查所需工具（含 `ss`、`ip`、`cmp`），缺失即报错退出（非零退出码，不改任何文件）。
- 结果码：`VPS_DEPLOY_OK`（已部署并缓存，未导入）、`VPS_DEPLOY_IMPORTED`、`VPS_DEPLOY_FAILED`；总超时 300 秒。实机部署尚未验证（NOT_TESTED）。

## 8. 手动清理（VPS 侧 `deploy-node.sh --remove` / `--uninstall`）

部署脚本还提供两个**仅限操作员在 VPS 上手动执行**的清理模式（路由器从不发送这些参数，LuCI 暂不暴露；脚本经 `fs.write` 固定在 `/var/lib/homenet-deploy/deploy-node.sh`）：

- `deploy-node.sh --remove vless-reality|hysteria2|vless-ws-tls [--vps-id ID]`：按协议移除单个节点。先在需要时执行第 7 节的旧导出迁移（当 `node.migrating` 存在或没有任何 `node.<协议>.json` 时，把导出中的节点原样写成各协议状态，避免丢失另一协议节点），再 `systemctl stop` / `disable` 并删除**恰好**该协议的单元（只碰 `homenet-xray-reality.service` / `homenet-xray-hy2.service` / `homenet-xray-wstls.service` 中对应的这一个单元名，从不使用通配符或其它单元），用剩余协议状态原子重建 `nodes.v1.json`（临时文件 + `chmod 600` + `mv`，`nodes_sha256` 与部署路径一致；`vps_id` 取自已校验的现有导出或 `--vps-id`；**最后一个节点时删除导出文件**而不是写入空数组，因为 schema 要求 1–16 个节点），最后删除该协议的配置、凭据与状态文件（含脚本自身产生的 `.bak` / `.tmp`）。只要另一协议仍在部署，共享的 Xray 二进制、`xray.installed`、脚本与目录都保留。幂等：协议已不存在时输出「nothing to remove」并返回 0，不改任何文件（含 mtime）。重复给出 `--vps-id` 报错 `duplicate --vps-id`（退出码 1，不改任何文件）。
- `deploy-node.sh --uninstall`：对每个协议各执行一次 `--remove`（同样的安全顺序），再删除其余托管文件（`/usr/local/lib/homenet-xray/{xray,xray.new}`、`/etc/homenet-export/nodes.v1.json(.tmp)`、状态目录里的 `deploy-node.sh`、旧版 `deploy-vless-reality.sh`、`xray.installed`、`node.migrating`、`.dl.*`、清理锁及中断回收遗留的 `cleanup.lock.stale.*`），最后对 `/var/lib/homenet-deploy`、`/etc/homenet-xray`、`/etc/homenet-export`、`/usr/local/lib/homenet-xray` 逐个 `rmdir`，**仅在目录为空时删除**；有未托管文件残留时保留目录并报告（绝不 `rm -rf` 顶层目录）。重复执行返回 0、无操作。
- 两个模式都持有一把**排它锁**（状态目录内用 `mkdir` 原子创建的锁目录，内含 pid；pid 已死的陈旧锁通过 `mv` 原子改名后回收——只有一个清理能改名成功，且改名后的锁仍须带着先前观察到的同一个死 pid，否则报错退出：放回时先用 `mkdir` 新建锁目录再移回 pid 文件，从不把目录 `mv` 到已存在的锁目录里（那样会嵌套），`mkdir` 失败说明已有更新的锁，被改名的旧锁直接删除；活的锁直接报错退出且不改任何文件；pid 文件缺失、为空或不是数字的锁视为被占用，同样报错退出，确认没有清理在运行后由操作员手动删除该锁目录；释放时只删除仍写着自身 pid 的锁）。**不得在路由器触发的部署进行期间运行清理，也不得同时运行两个清理**（锁只串行化清理，部署路径不取锁）。
  - 已知竞态（本来就禁止的用法）：三个及以上清理同时回收同一把陈旧锁时，极少数情况下两个清理可能都认为自己持有锁。因此**任何时候都不要并发运行清理**。
  - 若这种竞态留下一个没有 pid 文件的空 `cleanup.lock` 目录，之后的清理都会以「no valid pid」拒绝执行；确认没有清理在运行后，由操作员手动删除该目录即可（如 `rmdir /var/lib/homenet-deploy/cleanup.lock`）。
- 清理**从不修改防火墙**（不调用 `ufw` / `nft` / `iptables` / `ip6tables` / `firewall-cmd`，即使只读），也不会关闭已手工放行的端口；只删除本脚本家族创建的文件，不触碰其它单元或文件（如 `xray.service`、`xray@.service`、`/usr/local/bin/xray`、`/etc/xray/*`）。
- **路由器侧的已导入节点 / LKG 缓存不会被清理**：`--remove` / `--uninstall` 只改 VPS。已通过 `nezha_import` 导入该节点的凭据与意图、以及拉取的 LKG 缓存仍留在路由器上，需要时在 LuCI 中手动删除该节点后再 `sync` / `apply`。

---

本文档以 GPL-3.0-or-later 授权发布。
