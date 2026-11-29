# OpenClash（v3.1.2 声明式定版与 `secrets.yaml` 单一数据源）

本目录采用 **声明式渲染架构**：所有个人机密均集中存放在路由器本地 `/etc/openclash/sec_providers/secrets.yaml`（目录 `700`、文件 `600`），由统一入口 `homenet`（静态 Go 二进制，引擎实现位于 [internal/policy](../internal/policy)）完成规则拉取、配置渲染与内核预检；路由器上无需 Python 3。

## 文件清单

- [secrets.example.yaml](secrets.example.yaml)：结构化单一数据源模板，统一承载：
  - `controller_secret`（控制面板密钥）
  - `gist`（`token`、`raw_url` / 多源 `rules` 列表，支持 Secret Gist 或私库只读拉取）
  - `subscriptions.primary`（订阅1 URL）
  - `vps_nodes`（数组支持多节点；渲染时自动派生 `Self-Direct-Reality` 与以中转前置组为 `dialer-proxy` 的 `Self-Relay-Reality`，并强制写入 `support-x25519mlkem768: true`）
  - `personal_domains`（个人内网/DDNS 域名，自动注入 `fake-ip-filter`）
  - `high_risk_domains`（本地补充高风险域名，与 Gist 拉取的 `high_risk_custom.yaml` 合并去重）
- [OpenClash-v3.1.2-Final.example.yaml](OpenClash-v3.1.2-Final.example.yaml)：脱敏定版主配置模板，固化：
  - 双区支付组 `💳 跨区支付（PayPal）` 与 `💼 微软与办公`；
  - `github_domain` 严格位于 `microsoft_domain` 之前防遮蔽；
  - STUN/WebRTC（UDP 3478/19302 与相关域名）阻断与收窄；
  - 国内 CDN 与直连域名绑定国内 DoH；
  - 单端口 Reality 双模落地与 `lazy: false` 主动容灾回切；
  - **20 组二进制 `.mrs` 规则集**（低内存高效率）。
- [landing_nodes.example.yaml](landing_nodes.example.yaml)：渲染后 `landing_nodes.yaml` 的结构参考。
- [gist-self-host.example.yaml](gist-self-host.example.yaml)：GitHub Secret Gist 临时自建节点模板（对齐 `singbox-manager.sh --auto` 6 项输出参数，标准 `proxies:` 格式）。
- [high_risk_custom.example.yaml](high_risk_custom.example.yaml)：Secret Gist / 私库托管的 `high_risk_custom.yaml` 格式参考。

## VPS 参数自动导出与路由器一键拉取（`homenet pull-vps`）

1. **路由器生成专用 Dropbear 私钥**（仅用于只读拉取，权限 `600`）：
   ```sh
   mkdir -p /etc/openclash/sec_providers && chmod 700 /etc/openclash/sec_providers
   dropbearkey -t ed25519 -f /etc/openclash/sec_providers/vps_pull.key
   chmod 600 /etc/openclash/sec_providers/vps_pull.key
   ```
2. **VPS 端配置受限只读 `authorized_keys`**（将上一步输出的 `ssh-ed25519 ...` 公钥写入 VPS `/root/.ssh/authorized_keys`，强制限定仅允许读取参数文件）：
   ```text
   command="cat /etc/sing-box/client-params.json",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 <YOUR_PUBLIC_KEY> vps-pull
   ```
3. **路由器一键拉取回填并上线**（支持 `-p <ssh端口>`、`-i <私钥路径>`，加 `--apply` 自动联动 `sync && apply && doctor`）：
   ```sh
   ./homenet pull-vps root@<VPS_IP> --node LAX --apply
   ```

## GitHub Secret Gist 临时拉取说明（3 步极简过渡）

1. 在 GitHub 创建 **Secret Gist**（例如命名为 `gist-self-host.yaml`）；
2. 粘贴 [gist-self-host.example.yaml](gist-self-host.example.yaml) 并填入 `singbox-manager.sh --auto` 输出的 6 项 VPS 参数（`short-id` 务必保留双引号）；
3. 点击 **Raw** 复制链接并**去掉中间的 commit hash**（形如 `https://gist.githubusercontent.com/<USER>/<GIST_ID>/raw/<FILENAME>`），填入本地 `secrets.yaml` 的 `gist_landing_url` 后执行 `./homenet sync && ./homenet apply`（自动切换 `landing_nodes` 为 HTTP 拉取并保留本地缓存 `path` 与 `interval: 3600`）。

## 标准五步声明式工作流

```bash
# 1. 初始化 /etc/openclash/sec_providers(700) 与增量补全 secrets.yaml(600)
./homenet init

# 2. 拉取 Gist/私库规则校验合并 -> 渲染 landing_nodes 与主配置 -> clash_meta -t 预检
./homenet sync

# 3. 备份 /etc/config 与 /etc/openclash 至 /root/openclash_backups/ -> 清 cache.db -> 切 UCI 并探活（失败自动回滚）
./homenet apply

# 4. 一键只读体检（内存/OOM、fw3/fw4 WAN 侧 9090/7890/7892/7895 边界、DNS、节点、.mrs 规则集）
./homenet doctor

# 5. 如需回退，恢复最近快照并重载网络与 OpenClash
./homenet rollback
```

> 全部命令均支持追加 `--dry-run` 进行无副作用预演。
