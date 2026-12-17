<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Nezha V2 节点导出格式（homenet.node-export v1）

本文说明 VPS 侧导出文件的格式，以及路由器侧（`homenet`）如何通过 Nezha V2 MCP **只读**拉取它。日常拉取使用只读令牌，从白名单内的 VPS 读取节点导出和可选的状态文件，不执行远程命令。手动发起的[节点管理任务](./vps-nodes.md)另用部署令牌，权限和操作范围不同。

## 1. 固定路径与权限

| 项 | 值 |
|---|---|
| VPS 侧路径 | `/etc/homenet-export/nodes.v1.json`（节点导出），`/etc/homenet-export/status.v1.json`（可选状态，单独校验） |
| 文件权限 | `0600`，属主为运行 Nezha agent 的用户（agent 需能读取） |
| 节点导出上限 | 64 KiB（65,536 字节），超过即整体拒绝 |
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
| `protocol` | 只允许 `vless-reality`、`anytls`、`hysteria2`、`vless-ws-tls` 或 `vmess` |

按协议区分的其余字段（与路由器 vault 的 `node` 凭据字段完全一致；`server` 不接受带 zone 的 IPv6 如 `fe80::1%eth0`；出现未知字段即整体拒绝）：

| 协议 | 必填字段 | 可选字段与说明 |
|---|---|---|
| `vless-reality` | `server` `port` `uuid` `public_key` | `short_id` `sni` `fingerprint` `flow` `mlkem`（`on`/`off`，缺省 `on`：Xray 26.9.8+ 需内核 ≥ 1.19.9，仅老旧 Xray 1.8 需设 `off`） |
| `anytls` | `server` `port` `password` | `sni` `fingerprint` `ca_sha256` |
| `hysteria2` | `server` `port` `password` `fingerprint`（证书 DER SHA-256，64 位小写十六进制） | `sni` `up` `down` |
| `vless-ws-tls` | `server` `port` `uuid` `host` `path`（以 `/` 开头）`transport`（`ws` 或 `xhttp`） | `sni` `fingerprint` `ca_sha256`（详见 [vless-ws-tls.md](vless-ws-tls.md)） |
| `vmess` | `server` `port` `uuid` `network` | `network` 为 `ws` 或 `http` 时必填 `path`，可传 `host`。`tcp` 禁止这两项。可选 `cipher`、`tls`，`sni` 仅在 `tls` 为 `"true"` 时可用。 |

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
- 协议不在第 2 节列出的允许范围内，或缺少对应的必填字段。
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
- 缓存目录 `$HOMENET_ETC/cache/nezha/` 权限为 0700。状态和导出文件权限为 0600，拒绝软链。导出有变化时先写备用文件 `export-<vps_id>.<1或2>.json`，再原子更新 `state.json`。读取时只认已提交的记录并重新校验。未变化的旧版导出可以继续使用。降级至仅识别旧文件名的版本后可能需要重新拉取。
- 服务器状态附带导出摘要时，若与导出不符，保留上次成功的数据并显示不同步。旧脚本缺少摘要时仍校验传输和导出内容，无法核对两份数据的对应关系。
- 拉取**永不**自动导入或发布。导入需要管理员显式执行 `nezha_import`（或 `homenet nezha import --vps <id> [--node <name>…]`）。导入会更新凭据库和意图，仍需手动同步、检查并生效。
- **重复导入**时，系统按 VPS 编号和节点名生成的 ID 匹配。命中同一条记录会更新凭据和地区，保留已设置的显示名 `label`、连接模式 `mode` 与前置 `via`。改动上游节点名可能生成新 ID，导入前请核对差异。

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

即使令牌权限过高，日常拉取也只使用上述只读工具。
