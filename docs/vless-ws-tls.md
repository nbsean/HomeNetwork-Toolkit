<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# VLESS + WS / XHTTP + TLS（套 CDN）：`vless-ws-tls`

`vless-ws-tls` 通过 WebSocket（`ws`）或 XHTTP（`xhttp`）叠加外层 TLS 传输 VLESS，适合置于 CDN 之后或使用自有域名直连。

::: info v3.0.0 变更
旧版一键部署入口（CLI `homenet vps deploy` 与 RPC `task_start_vps_deploy`）已退役。**新建 `vless-ws-tls` 节点请直接使用控制台「维护与同步 → 节点管理」**（见 [VPS 统一节点管理](vps-nodes.md)）；本文保留作为 `vless-ws-tls` 的协议细节、Mihomo 编译规则与旧版一键节点清理参考。
:::

## 前提（由管理员准备）

1. **域名与 CDN**：将域名解析到 VPS（或经 CDN 回源到 VPS）。CDN 需开启 WebSocket（`ws`）或 HTTP/2 回源（`xhttp`），回源端口与节点端口一致（`443` 或 `1024–65535`）。
2. **自有域名证书**：PEM 格式证书与私钥放在 VPS `/etc/homenet-xray/tls/<host>.crt` 与 `.key`（可用 [acme-renew.sh](acme-renew.md) 自动签发与续期）。
   - **不生成自签证书**：证书缺失、不可读或公私钥不匹配时拒绝启动，不改动任何文件；
   - 启动后自动核对本地 TLS 握手证书（需 `openssl` 与 `timeout`）。
3. **防火墙**：控制台「节点管理」会自动放行/关闭自身创建的端口；旧版 `deploy-node.sh` 不修改防火墙。

## 部署

路由器（LuCI 之外，命令行或 ubus）：

```sh
# 历史示例（v3.0.0 起该命令已退役，仅作旧命令格式参考）
homenet vps deploy --protocol vless-ws-tls --vps-id 7 --port 443 \
  --host edge.example.net --path /edge-a1 --transport ws \
  --node-name jp3 --region JP [--auto-import]   # 一次性部署 PAT 从标准输入读取
```

ubus `task_start_vps_deploy` 的参数闭集：`vps_id`、`protocol`、`port`、`host`、`path`、`transport`、`node_name`、`region`、`auto_import`、`deploy_pat`。不接受 `sni` / `dest`。路由器向 VPS 发送的固定命令模板为：

```
exec '/var/lib/homenet-deploy/deploy-node.sh' --protocol 'vless-ws-tls' --port '<P>' --host '<H>' --path '<路径>' --transport '<ws|xhttp>' --node-name '<N>' --region '<R>' --vps-id '<ID>'
```

| 参数 | 规则 |
|---|---|
| `host` | 仅小写、至少两级、每级 1–63 字符、总长不超过 253、最后一级不是纯数字（不能是 IP）、不含 `acme` / `cert` / `priv` / `key` / `fullchain` / `begin`（与 Hysteria2 自定义 `sni` 相同） |
| `path` | 以 `/` 开头，最长 64 字节；只允许 `[A-Za-z0-9._-]` 与单个 `/`；不允许 `//`、`..`，不含上述敏感词 |
| `transport` | `ws` 或 `xhttp` |

在 VPS 上手动执行时，操作员还可以用 `--tls-cert` / `--tls-key` 指定其他绝对路径（只允许 `[A-Za-z0-9._/-]`，不允许 `..`）；路由器从不发送这两个参数。

## VPS 侧行为

- TCP 端口在 TCP 协议之间唯一：`vless-reality` 已占用的端口不能再给 `vless-ws-tls`（反之亦然），部署在改动任何文件之前报错退出；`hysteria2` 走 UDP，可以与它们使用相同的端口号。部署后的监听检查要求该端口的监听进程就是 `homenet-xray-wstls.service` 的主进程（`ss -p` 与 `MainPID`），端口被其他进程占用时部署失败，不会把未运行的节点报告为成功。
- UUID 只在 VPS 上生成一次（`/var/lib/homenet-deploy/wstls.env`，0600），由 `wstls.ok` 封印；封印缺失或不一致时整组重新生成并输出 `replaced by a new`，客户端需重新导入。
- 配置 `/etc/homenet-xray/vless-ws-tls.json`（VLESS 入站，`network` 为 `ws` 或 `xhttp`，`security: tls`，`serverName` 为 `host`；`ws` 的 ALPN 为 `http/1.1`，`xhttp` 为 `h2, http/1.1`，`xhttpSettings.mode` 为 `auto`），独立单元 `homenet-xray-wstls.service`。重复部署不改任何文件、不重启；证书或私钥内容变化（续期）时只重启该单元；新证书的摘要只在单元成功重启并确认监听之后才记录，重启失败时下次部署会再次重启。
- 导出节点：

  ```json
  {"fingerprint":"chrome","host":"edge.example.net","name":"jp3","path":"/edge-a1","port":"443","protocol":"vless-ws-tls","region":"JP","server":"edge.example.net","transport":"ws","uuid":"<UUIDv4>"}
  ```

  `server` 是客户端连接的地址，即 `--host`（CDN / 自有域名），不是 VPS 的 IP。导出中没有证书或私钥。
- 清理：`deploy-node.sh --remove vless-ws-tls [--vps-id ID]` 停用并删除该单元、配置、UUID 与导出节点；`--uninstall` 同样处理。两者都**不删除** `/etc/homenet-xray/tls/` 下管理员自己的证书，因此 `/etc/homenet-xray` 目录会保留并在输出中说明。

## 路由器侧（Mihomo）

导入后，编译器为该节点生成：

```yaml
  - name: "JP-Self-Direct-<显示名称>"   # 节点显示名称；重名时回退内部 id
    type: vless
    server: "edge.example.net"
    port: 443
    uuid: "<UUIDv4>"
    network: ws            # 或 xhttp
    tls: true
    udp: true
    servername: "edge.example.net"   # 凭据中的 sni，未设置时为 host
    client-fingerprint: "chrome"
    ws-opts:
      path: "/edge-a1"
      headers:
        Host: "edge.example.net"
    # xhttp 时改为：
    # xhttp-opts:
    #   path: "/edge-a1"
    #   host: "edge.example.net"
```

- 键名已对照 MetaCubeX/mihomo `adapter/outbound/vless.go` 与 `vmess.go`（`WSOptions`）在 v1.19.2 与 v1.19.34 的源码核实。
- **XHTTP 的内核门槛**：v1.19.2 至 v1.19.21 的 `VlessOption` 没有 `xhttp-opts`（v1.19.22 起才有）。与 AnyTLS 一样，按 G2 双内核门禁保守要求 **v1.19.34**：有标准版本号且低于此版本时，编译以 `outbound_core_version` 拒绝；自 v2.2.0 起，对于没有标准版本号的 alpha / Smart 内核改为在内存中做配置预检，通过即放行。`ws` 在 v1.19.2 上即可使用，没有额外门槛。
- 从不输出 `skip-cert-verify`；`audit_v4` 与生成后的复检对任何带 `skip-cert-verify: true` 的代理，以及没有 `tls: true` 的 `ws` / `xhttp` VLESS 代理报 `tls_bypass`（`fail`）。
- `intent_get.capabilities.vps_protocols` 含 `vless-ws-tls` 时，后端支持此类型（契约 3）。

## 测试

- `tests/test_vps_deploy_script.py`：WS / XHTTP 部署、重复部署零改动、证书续期只重启、缺证书时零改动失败（不生成自签证书）、非法输入零改动拒绝、三协议并存、`--remove vless-ws-tls` 幂等且保留证书、`--uninstall`、封印不一致时重建。
- Go：`internal/nezha`（参数校验、命令模板、导出解析与导入）、`internal/vault`（字段闭集）、`internal/compiler`（生成结果、XHTTP 内核门槛、`tls_bypass`）、`internal/surface`（ubus 参数闭集与命令行参数）。
- G2：`v4-wstls-base.yaml` 在 v1.19.2 与 v1.19.34 上执行 `mihomo -t`；`v4-wstls-xhttp.yaml` 在 v1.19.34 上执行 `mihomo -t`，在 v1.19.2 上由编译器拒绝。
- 实机：v1.3.0 在测试 VPS 上用测试 CA 签发的证书验证了部署、TLS 握手与 WebSocket 升级；经 CDN 以及使用公共 CA 证书的部署尚未验证（NOT_TESTED）。

## 可选 CA 证书指纹（v1.3 B3a）

节点凭据可另带只写的 `ca_sha256`（服务器实际发送的某张 CA 证书的 DER SHA-256，编译为 Mihomo TLS `fingerprint`，要求内核 ≥ v1.19.34）。含义与计算方法见 [ca-fingerprint.md](ca-fingerprint.md)。
