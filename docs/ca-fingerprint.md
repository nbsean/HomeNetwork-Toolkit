<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 可选 CA 证书指纹：`ca_sha256`

v1.3 B3a 起，`vless-ws-tls` 与 `anytls` 节点凭据可以带一个可选的 `ca_sha256`。它与其他凭据一样**只写不读**：写入后任何读取接口都不会返回它的值。

## 取值与比对方式

- 格式：64 位**小写**十六进制，不含冒号或空格。其他写法（大写、带冒号、长度不对）返回 `E_VALIDATION`（路径 `fields.ca_sha256`，代码 `pattern`）。
- 含义：服务器在 TLS 握手中**实际发送**的某张证书的 DER 编码的 SHA-256。通常取签发服务器证书的那张中间 CA。
- 编译结果：Mihomo 代理的 TLS `fingerprint` 键（`client-fingerprint` 仍是浏览器指纹，二者不同）。从不输出 `skip-cert-verify`。

以下行为据 MetaCubeX/mihomo `component/ca` 源码（v1.19.2、v1.19.19、v1.19.20、v1.19.34）核对，未在实机上验证：

1. 设置了 `fingerprint` 后，Mihomo **不再**使用系统 / 内置 CA 库校验，只按指纹校验。
2. 指纹与服务器发来的证书链逐张比对（第 1 张是服务器证书）。
3. 命中服务器证书本身：直接通过，只做指纹比对。
4. 命中链中后面的 CA 证书：以这张证书作为**唯一信任根**，校验服务器证书的有效期与签发关系；**v1.19.20 起**还校验 SNI 主机名。被校验的名字：`vless-ws-tls` 是 `servername`（`sni`，否则 `host`）；`anytls` 是 `sni`，没有 `sni` 时（编译结果不输出 `sni`）是 `server`。被校验的名字为空时**跳过**主机名校验。
5. 没有任何一张命中：握手失败。服务器不发送的证书（通常是根 CA）永远不会命中。

v1.19.2 只做指纹比对：命中链中任意一张即通过，不校验链与主机名（v1.19.19 已校验链，但不校验主机名）。因此**设置了 `ca_sha256` 的节点要求内核 ≥ v1.19.34**（与 XHTTP、AnyTLS 相同的 G2 双内核门禁），内核版本不足时编译拒绝（`outbound_core_version`）。

## 计算方法

先确认服务器实际发送了哪些证书（`<域名>` 换成节点的 SNI，`<端口>` 换成节点端口）：

```sh
openssl s_client -connect <域名>:<端口> -servername <域名> -showcerts </dev/null 2>/dev/null
```

把要固定的那张 CA 证书（输出中第 2 张或之后的 `-----BEGIN CERTIFICATE-----` 块）保存为 `ca.pem`，然后：

```sh
openssl x509 -in ca.pem -outform DER | sha256sum | cut -d' ' -f1
```

输出即为 `ca_sha256`（已是小写、无冒号）。`openssl x509 -noout -fingerprint -sha256` 得到的是同一个哈希，但为大写并带冒号，需去掉冒号并转小写后才能写入。

## 适用范围

- 只适用于 `vless-ws-tls` 与 `anytls`。`capabilities.ca_fingerprint_protocols`（`["anytls","vless-ws-tls"]`）列出这些协议，界面应只为它们提供该字段。
- `hysteria2`：`fingerprint` 已是必填的服务器证书指纹，不接受 `ca_sha256`。
- `vless-reality`：没有证书链，不接受 `ca_sha256`。
- 在这两种节点上写入 `ca_sha256` 返回 `E_VALIDATION`（路径 `fields.ca_sha256`，代码 `unknown_key`）。

## 注意

- 套 CDN 的 `vless-ws-tls`：客户端看到的是 **CDN 边缘**发送的证书链，不是 VPS 上的证书。指纹必须按客户端实际连接到的链计算；CDN 更换中间 CA 后节点会连不上，需要重新计算并写入。
- 中间 CA 更换（证书续期时可能发生）同样会使指纹失效。不设置 `ca_sha256` 时按常规 CA 库校验，不受影响。
