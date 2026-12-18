<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# 路线图（HomeNetwork-Toolkit）

## 历史（v0.3.x）

> 说明：下文提到的 `xray/`、`sing-box/`、`docker/`、`ip-check/` 运维脚本不包含在公开仓库中，此处仅保留历史记录。

1. **P0 安全加固（4 项）**：
   - GitHub PAT 防跨域泄露（URL 域名白名单、禁非 HTTPS/userinfo/异常端口/未验证跨域重定向、PAT 零 CLI/日志暴露）；
   - `homenet rollback` 归档安全恢复（目录边界校验、SHA256 强制校验、隔离预解压、防绝对路径/`../` 穿越与越界软硬链接、仅恢复 `/etc/config` 与 `/etc/openclash`）；
   - OpenClash 管理 API 默认绑 `127.0.0.1:9090` 并强认证、DNS 与代理监听分离、`homenet doctor` 动态解析实际配置端口；
   - `xray/vps-reality-ops.sh` 新旧版密钥解析兼容（排除 `Password`/`Hash32`、未知格式安全失败、`xray run -test` 后原子替换、`support-x25519mlkem768` 按版本条件启用）。
2. **P1 运行逻辑修复与 sing-box 稳定性**：
   - `homenet apply` 事务化预检与自动回滚（备份校验可恢复前不删 `cache.db`、禁 `|| true` 掩盖错误）；
   - `probe_connectivity` 7 层分层探活；
   - `openclash/secrets-engine.py` 严格 YAML 子集校验与双文件事务更新（PR-G4 起由 Go `internal/policy` 承接，Python 引擎已删除）；
   - 多源私有规则合并去重（拦截 HTML/空规则/非法语法/`MATCH` 注入与 `.list`/`.mrs` 输入）；
   - `homenet doctor` 深度 `fw3/fw4` 只读检测（无法确认报 `UNKNOWN`）；
   - `ip-check/dualstack-leak-check.sh` 真实 RFC 5389 STUN Binding Request/Response（UDP 3478/19302）；
   - `sing-box/singbox-manager.sh` 临时校验原子替换、失败清理、更新恢复旧镜像与配置、固定 digest 与 `600` 权限备份。
3. **9 项核心功能落地**：
   - Docker 官方 APT 自动安装与日志轮转基线（`docker/install-docker.sh`）；
   - VLESS REALITY 完整生命周期管理（`xray/vps-reality-ops.sh`）；
   - TLS 自动证书管理与到期监控（`security/tls-cert-manager.sh`）；
   - 多用户节点管理 UUID 增删改查与原子重载（`xray/xray-users.py`）；
   - `US-Self-` / `AP-Self-` 命名体系与链式中转自动适配；
   - OpenClash 完整单文件 YAML 导出（`./homenet export`）；
   - 统一配置备份管理与恢复（v2.0.0 起为 `homenet backup`）；
   - 安全基线只读审计与网络故障诊断闭环（v2.0.0 起并入 `homenet doctor`）。

## 实机验证

- 已发布版本的变化见 [CHANGELOG.md](https://github.com/nbsean/HomeNetwork-Toolkit/blob/main/CHANGELOG.md)。验证范围以对应版本明确记录的环境和结果为准。

## 连接恢复

[网络诊断](./homenet-web.md#查看最近切换和更新影响)可查看疑似断流、复测等待和切换后的连接收发情况。前置和落地池按需复测。自定义出口组可以单独开启快速恢复，保留手动固定、回落或拒绝选择。已有连接可能需要应用重连。

## 后续待办

- [ ] 继续验证低内存下多个前置同时恢复，以及 Smart 切回后首个实际请求的耗时。分别记录内核切回、DNS 恢复和业务请求成功的时间，核对长时间空闲时的探测次数。

## 明确不做（Out of Scope）

以下协议已确认**不在本仓库规划与支持范围内**：
- **TUIC v5**（Out of Scope）

以下功能经评估不做（2026-12-08）：
- **VPS 共享端口的 PROXY protocol（转发访问者真实 IP）**：家用场景没有按来源 IP 审计的需求，却要同时改路由器、VPS 前置和各节点内核三处。
- **VPS 共享端口只放行白名单域名**：现在未注册的域名交给 Reality 节点（有的话）回落到伪装站，没有 Reality 节点时直接断开，已能抵抗探测。
- **路由器自动下载或替换代理内核**：替换出错会直接断网，内核来源应由用户决定。见 [代理内核：正式版与 Smart 测试版](core-choice.md)。
- **日常 CI 用 Smart 测试版检查配置**：测试版没有固定版本，会让构建结果随上游变化。

暂缓（有实际需求再做）：
- 版本号里同时带 `vX.Y.Z` 和 `alpha` 的特殊测试版内核：现在按其中的版本号判断，常规正式版和常规 Smart / alpha 内核都已正常工作。
---

本文档以 GPL-3.0-or-later 授权发布。
