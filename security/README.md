# 安全检查与 TLS 证书管理（Security）

## 目录边界

本目录存放只在 VPS 上使用的 TLS 证书工具。路由器侧的安全基线检查已并入 `homenet doctor` 的「安全」部分（配置目录与 TLS 私钥权限、SSH 密码登录）。

## 当前工具

- [tls-cert-manager.sh](tls-cert-manager.sh)：支持 ACME（`acme.sh` / `certbot`）证书签发、续期、到期天数巡检（`status`）与 `700/600` 私钥权限隔离（支持 `--dry-run`）。