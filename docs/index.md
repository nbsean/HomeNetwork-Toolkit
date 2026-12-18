---
layout: home

hero:
  name: HomeNetwork-Toolkit
  text: OpenWrt 声明式 OpenClash 运维工具
  tagline: 声明式编译校验 · 事务化自动回滚 · 零依赖离线控制台 · VPS 统一节点管理
  actions:
    - theme: brand
      text: 快速上手 →
      link: /getting-started
    - theme: alt
      text: 控制台指南
      link: /homenet-web
    - theme: alt
      text: 分流与 DNS
      link: /homenet-web#按需启用规则
    - theme: alt
      text: 下载最新版本
      link: https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest

features:
  - icon: 🧩
    title: 零手改 YAML · 声明式编译
    details: 只维护 intent.json 与 secrets.yaml，编译前执行无环、拨号约束与敏感组隔离校验，生成带版本摘要的暂存代际。
  - icon: 🛡️
    title: 事务发布 · 自动回滚与热重载
    details: 应用前保留快照，发布后检查连接与 DNS。日常改订阅与规则优先热重载，检查失败时尝试回滚。
  - icon: 🖥️
    title: 轻量独立控制台 homenet-web
    details: 预先打包的离线单页应用，专用 uhttpd 仅监听 LAN，无需 Python / Node.js / bash，支持浅色/深色主题与中英双语。
  - icon: ☁️
    title: VPS 统一节点管理
    details: 对接 Nezha V2，支持 Docker 托管（443 共享端口只读 SNI 分流）、宿主机 systemd 全六种协议部署（无需 Docker）与已有第三方节点识别接管。
---

<!-- release:version -->

**文档版本 v4.10.0** · [功能版本](./homenet-web.md#feature-versions)

<!-- /release:version -->

[设置流媒体出口与自动复测](./homenet-web.md#media-exits) · 可选订阅地区或落地池，分别指定断联时回落或拒绝。

## 控制台预览

<img class="hn-light-only" alt="HomeNet 控制台总览（浅色）" src="./assets/console-overview.png" />
<img class="hn-dark-only" alt="HomeNet 控制台总览（深色）" src="./assets/console-overview-dark.png" />

### 线路与分流

进入 AI 专用、高质量 IP 或自建落地池，勾选需要走该出口的服务。也可以在「服务出口与规则更新」中查看来源、核对更新时间或恢复默认。[查看操作步骤和断联说明](./homenet-web#service-routing)

![线路与分流（订阅流量进度、自建节点与落地池、高低频折叠设置）](./assets/console-routes.png)

### 外部回连

![外部回连（入站入口、客户端 YAML 与二维码导出）](./assets/console-inbound.png)

### 维护与同步（节点管理与同步）

![维护与同步（节点管理与同步、自有域名证书、快照回滚）](./assets/console-maintenance.png)

<style>
.hn-dark-only { display: none; }
.dark .hn-light-only { display: none; }
.dark .hn-dark-only { display: block; }
</style>
