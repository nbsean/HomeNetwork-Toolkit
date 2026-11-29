# 安全规范

仅提交源代码和脱敏模板。禁止提交真实节点 UUID、密码、REALITY 私钥、订阅地址、SSH 密钥、TLS 私钥及 GitHub Token。

.gitignore 不会清除历史中的秘密；泄露后立即轮换凭据。脚本尚未完成 VPS 实机验证，部署前检查端口、Docker 防火墙及回滚能力。
