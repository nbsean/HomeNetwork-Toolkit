# 更新记录

## 0.3.1（dev · P0/P1 安全与稳定性加固 + 9 项核心功能）

- **阶段 1（P0 安全加固）**：PAT 域名白名单与防跨域重定向、`rollback` SHA256 与隔离预解压防穿越、OpenClash 默认 `localhost` 监听分离与 `doctor` 动态端口解析、Xray 新旧版密钥解析兼容（排除 `Password`/`Hash32`）与条件启用 `support-x25519mlkem768`。
- **阶段 2（P1 逻辑修复 + sing-box 稳定性）**：`homenet apply` 事务预检与自动回滚、7 层分层探活、严格 YAML 子集与双文件事务写入、多源私有规则合并校验、`fw3/fw4` 深度只读检测（`UNKNOWN` 显式上报）、真实 RFC 5389 STUN 探测（3478/19302）、`singbox-manager.sh` 固定 digest 与完整回滚。
- **阶段 3（9 项核心功能）**：Docker 官方源安装、VLESS REALITY 完整生命周期、TLS ACME 证书管理、Xray 多用户 UUID CRUD、`US-Self-`/`AP-Self-` 命名与链式中转自动适配、OpenClash 完整 YAML 导出、统一备份管理、安全审计与网络诊断闭环。
- **阶段 4（CI 与路线图）**：升级 `.github/workflows/validate.yml`（固定工具版本、ShellCheck、单测、YAML 校验、敏感扫描、合成渲染与 Xray/sing-box 配置校验），在 `docs/ROADMAP.md` 明确将 Hysteria 2、AnyTLS、TUIC v5、Shadowsocks 2022 标记为 Out of Scope。

## 0.3.0（dev · 声明式架构重构）

- 重构为“结构化单一数据源（`openclash/secrets.example.yaml`）+ 五命令统一入口（`homenet`）”架构，固化 20 组二进制 `.mrs` 规则集。

## 0.1.0（初始化测试版）

- 建立家庭网络工具仓库及中文文档，收录 sing-box Docker Manager v1.0 基础测试版。
