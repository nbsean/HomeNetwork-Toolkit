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

## 7. 一键部署（v3.0.0 已退役）

> v3.0.0 移除了一键部署的入口：CLI `homenet vps deploy` 与 RPC `task_start_vps_deploy` 都不再提供。新建节点使用控制台的 `task_start_vps_nodes`（Docker 或宿主机方式，见 [vps-nodes.md](vps-nodes.md)）。
>
> `vps/deploy-node.sh` 仍随包发布，但只保留 `--remove` / `--uninstall` 两个清理模式；路由器删除既有的一键宿主机节点时仍会上传并执行它（`--remove <proto> --vps-id <id>`）。本节其余内容已随入口一起删除。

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
