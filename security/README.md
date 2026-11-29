# 安全检查与 TLS 证书管理（Security）

## 目录边界

本目录负责**自动 TLS 证书生命周期管理**与**跨节点（路由 / VPS）安全基线只读审计**。

## 当前工具

- [tls-cert-manager.sh](tls-cert-manager.sh)：支持 ACME（`acme.sh` / `certbot`）证书签发、续期、到期天数巡检（`status`）与 `700/600` 私钥权限隔离（支持 `--dry-run`）。
- [security-audit.sh](security-audit.sh)：只读审计 `sec_providers/` 权限、TLS 私钥权限及 SSH 密码登录基线。
