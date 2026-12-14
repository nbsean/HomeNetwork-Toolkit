<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# VLESS + WS / XHTTP + TLS（套 CDN）：`vless-ws-tls`

`vless-ws-tls` 通过 WebSocket（`ws`）或 XHTTP（`xhttp`）叠加外层 TLS 传输 VLESS，适合置于 CDN 之后或使用自有域名直连。

请在「维护与同步 → 节点管理」创建或维护节点。

## 前提（由管理员准备）

1. **域名与 CDN**：将域名解析到 VPS（或经 CDN 回源到 VPS）。CDN 需开启 WebSocket（`ws`）或 HTTP/2 回源（`xhttp`），回源端口与节点端口一致（`443` 或 `1024–65535`）。
2. **自有域名证书**：PEM 格式证书与私钥放在 VPS `/etc/homenet-xray/tls/<host>.crt` 与 `.key`（可用 [acme-renew.sh](acme-renew.md) 自动签发与续期）。
   - 创建前核对域名、证书链和私钥。证书更新后的检查与重启条件见[证书续期](./acme-renew.md)。
3. **防火墙**：控制台「节点管理」会自动放行/关闭自身创建的端口。

## 创建和导入

1. 在对应 VPS 的节点列表点击「新建节点」，选择 Docker 或宿主机，再选择 VLESS + TLS（WS / XHTTP）。
2. 填写名称、地区、端口和下表中的参数。Docker 节点可用共享端口，需满足域名分流条件。宿主机节点使用独立端口，不能占用共享前置端口。
3. 核对节点列表和导出状态。需要在路由器使用时，导入对应节点，确认连接模式和前置后再同步、检查并生效。

| 参数 | 规则 |
|---|---|
| `host` | 仅小写、至少两级、每级 1–63 字符、总长不超过 253、最后一级不是纯数字（不能是 IP）、不含 `acme` / `cert` / `priv` / `key` / `fullchain` / `begin`（与 Hysteria2 自定义 `sni` 相同） |
| `path` | 以 `/` 开头，最长 64 字节；只允许 `[A-Za-z0-9._-]` 与单个 `/`；不允许 `//`、`..`，不含上述敏感词 |
| `transport` | `ws` 或 `xhttp` |

节点导出使用 `host` 作为客户端连接地址，包含连接凭据，请勿公开分享。删除节点和管理证书是两项独立操作，清理前先核对其他节点是否共用该证书。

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
- **XHTTP 的内核门槛**：v1.19.2 至 v1.19.21 的 `VlessOption` 没有 `xhttp-opts`（v1.19.22 起才有）。与 AnyTLS 一样，按 G2 双内核门禁保守要求 **v1.19.34**：有标准版本号且低于此版本时，编译以 `outbound_core_version` 拒绝；对于没有标准版本号的 alpha / Smart 内核改为在内存中做配置预检，通过即放行。`ws` 在 v1.19.2 上即可使用，没有额外门槛。
- 从不输出 `skip-cert-verify`；`audit_v4` 与生成后的复检对任何带 `skip-cert-verify: true` 的代理，以及没有 `tls: true` 的 `ws` / `xhttp` VLESS 代理报 `tls_bypass`（`fail`）。
- `intent_get.capabilities.vps_protocols` 含 `vless-ws-tls` 时，后端支持此类型（契约 4）。

## 测试

- `tests/test_vps_node_manager.py` 覆盖当前节点管理流程，`tests/test_vps_acme_renew.py` 覆盖证书签发与续期。
- Go：`internal/nezha`（参数校验、命令模板、导出解析与导入）、`internal/vault`（字段闭集）、`internal/compiler`（生成结果、XHTTP 内核门槛、`tls_bypass`）、`internal/surface`（控制台请求与导入）。
- G2：`v4-wstls-base.yaml` 在 v1.19.2 与 v1.19.34 上执行 `mihomo -t`；`v4-wstls-xhttp.yaml` 在 v1.19.34 上执行 `mihomo -t`，在 v1.19.2 上由编译器拒绝。
- 经 CDN 和使用公共 CA 证书的部署尚未完成实机验证。

## 可选 CA 证书指纹

节点凭据可另带只写的 `ca_sha256`（服务器实际发送的某张 CA 证书的 DER SHA-256，编译为 Mihomo TLS `fingerprint`，要求内核 ≥ v1.19.34）。含义与计算方法见 [ca-fingerprint.md](ca-fingerprint.md)。
