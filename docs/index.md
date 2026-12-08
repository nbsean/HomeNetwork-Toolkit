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
      text: 下载最新版本
      link: https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest

features:
  - icon: 🧩
    title: 零手改 YAML · 声明式编译
    details: 只维护 intent.json 与 secrets.yaml，编译前执行无环、拨号约束与敏感组隔离校验，生成带版本摘要的暂存代际。
  - icon: 🛡️
    title: 事务发布 · 自动回滚与热重载
    details: 自动完成加锁、白名单快照（含 SHA-256）、原子发布与探活；失败自动恢复，日常改订阅与规则热重载不断网。
  - icon: 🖥️
    title: 轻量独立控制台 homenet-web
    details: 无构建纯离线单页应用，专用 uhttpd 仅监听 LAN，无需 Python / Node.js / bash，支持浅色/深色主题与中英双语。
  - icon: ☁️
    title: VPS 统一节点管理
    details: 对接 Nezha V2，支持 Docker 托管（443 共享端口只读 SNI 分流）、宿主机 systemd 全六种协议部署（无需 Docker）与已有第三方节点识别接管。
---

## 控制台预览

![HomeNet 控制台总览](./assets/console-overview.png)

### 线路与分流

![线路与分流](./assets/console-routes.png)

### 维护与同步（统一 VPS 节点管理）

![维护与同步](./assets/console-maintenance.png)
