# VPS 托管节点（Docker）：`task_start_vps_nodes`

v2.3.0 起，路由器经哪吒（Nezha V2 MCP）在 VPS 上用 Docker 创建、修改、删除和升级代理节点，并负责放行 / 关闭对应端口。每次操作都使用**一次性部署 PAT**（只在内存中传递，任务结束即可在面板吊销），与一键部署相同；日常状态由只读 PAT 的定时拉取读取。

VPS 侧脚本是 [`vps/node-manager.sh`](../vps/node-manager.sh)，随 `homenet` 包安装在路由器的 `/usr/share/homenet/vps/`，每次任务上传到 VPS 的 `/var/lib/homenet-deploy/node-manager.sh`（sha256 校验、暂存后改名），然后以固定命令模板执行一次。

## 前提

- **系统**：VPS 使用 systemd，Debian / Ubuntu 可一键安装 Docker（其他发行版需自行安装）。
- **依赖**：`python3`（≥ 3.7，仅标准库）、`ip`、`ss`、`openssl`，以及 `docker`（「安装 Docker」操作本身除外）。接管 / 还原另需 `systemctl`。
  - 脚本在做任何改动之前先检查依赖；缺少时列出全部缺失项并以退出码 10 结束，路由器显示为「VPS 缺少依赖：…（未做任何改动；安装后重试）」，结果码为 `missing_dependency:<名称,…>`。
- **令牌**：部署 PAT 的 scope 与一键部署相同（只含该 VPS 的 `server:exec` 与文件写入，见 [nezha-export.md](nezha-export.md) 第 7 节）。

## 操作（action）

| action | 参数（options，均为字符串） | 说明 |
|---|---|---|
| `list` | — | 刷新状态与导出文件 |
| `add` | `proto` `name` `region`（必填），`port` `sni` `dest` `host` `path` `transport` | 新建一个节点（一个容器） |
| `edit` | `name`（必填），`port` `sni` `dest` `region` `rotate`=`yes` | 修改端口 / SNI / 地区，或更换全部凭据 |
| `remove` | `name` | 删除容器与配置，关闭只为它放行的端口；路由器上导入的同名节点一并删除（仍在落地池中的保留并提示） |
| `upgrade` | — | 逐个用本版本固定的镜像重建容器并检查端口；失败的节点退回原镜像 |
| `front` | `port` | 共享端口（默认 443），只在没有节点共享当前端口时可改 |
| `takeover` | `source` | 接管已有节点（见下文） |
| `restore` | `name` | 撤销接管：删除托管容器，重新启用并启动原服务 |
| `install-docker` | — | 从 Docker 官方软件源（校验签名）安装 Docker Engine；已安装时不做改动 |

每个参数都在路由器上按封闭规则校验后才下发（节点名 `^[a-z0-9_]{1,24}$`；端口 443 或 1024–65535；`sni` / `host` 与 Hysteria2 自定义 SNI 规则相同；`dest` 为 `主机:端口`）。VPS 脚本对同样的参数再按相同规则检查一次。

## 协议与端口

| 协议 | 内核 | 端口 |
|---|---|---|
| `vless-reality` | Xray | 可共享（按 SNI 分流） |
| `vless-ws-tls`（WS / XHTTP，需自有域名证书） | Xray | 可共享 |
| `anytls` | sing-box | 可共享；无自有证书时用自签证书并固定指纹 |
| `hysteria2` | Xray | UDP；自签证书并固定指纹 |
| `vmess-ws` | Xray | 必须单独端口 |
| `ss2022` | sing-box | 必须单独端口；路由器暂不能把它作为自建节点导入，只在状态中显示 |

**共享端口**：一个 nginx 容器（`hn-front`，stream 模块 `ssl_preread`）监听 TCP 共享端口，只读取 TLS 握手中的 SNI 并转发到各节点的本机端口，**不解密流量**。同一共享端口上的节点 SNI 必须不同。UDP 端口与 TCP 端口互不冲突。

**镜像**：Xray 26.11.9、sing-box 1.14.5、nginx 1.28，按多架构镜像索引的 sha256 固定（amd64 / arm64），随 HomeNet 版本更新；「升级内核」即切换到当前版本固定的镜像。

## 防火墙

- **只改自己加的规则**：只增删 node-manager 自己添加的规则：ufw 规则带注释 `homenet:<端口>/<协议>`，nftables 在独立的 `inet homenet` 表，iptables 规则带同样的注释；另在 `/etc/homenet-nodes/fw-<端口>-<协议>` 记录归属。firewalld 没有注释，只靠这份记录判断归属。
- **已放行的端口**：端口已被其他规则放行时不新增规则，删除节点时也不会动那条规则（结果中显示 `already_open` / `not_ours_kept`）。
- **共享端口**：最后一个使用它的节点删除后才关闭。
- **从不改动**：SSH 以及任何不是本脚本添加的规则。
- **云安全组**：云厂商控制台的安全组在 VPS 之外，结果中以 `cloud_firewall_hint`（如 `443/tcp`）提示需要放行的端口。

## 接管已有节点

`source` 可以是：

- 识别结果中的宿主机节点（`ex_vr_<端口>`、`ex_at_<端口>`，即 systemd 服务运行的 Reality / AnyTLS）；
- 一键部署的节点（`deploy:vless-reality`、`deploy:hysteria2`、`deploy:vless-ws-tls`）。

**流程**：

1. 在 VPS 本机读取原配置（**私钥、证书不离开 VPS**），用原端口和原凭据生成托管节点，路由器上已导入的节点无需修改；
2. 读到的值先通过与命令行参数相同的检查，不合格时直接拒绝，原服务不受影响；
3. 停止原服务并启动容器，检查端口；**失败时删除容器并重新启动原服务**；
4. 成功后禁用原服务（只停用，不删除）；之后可随时 `restore`。

第三方面板（x-ui、3x-ui、Marzban 等）管理的节点、不是 systemd 服务的进程、Docker 里运行的节点不接管（Docker 节点请新建托管节点后自行删除旧容器）。

## 文件

| 路径 | 内容 |
|---|---|
| `/etc/homenet-nodes/nodes.json`（0600，目录 0700） | 托管节点状态，**含凭据，只留在 VPS** |
| `/etc/homenet-nodes/<名称>/` | 各节点容器配置（只读挂载进容器） |
| `/etc/homenet-nodes/front/nginx.conf` | 共享端口的 SNI 分流配置 |
| `/etc/homenet-export/nodes.v1.json`（0600） | 客户端导出（homenet.node-export v1），与一键部署的节点合并；被接管的一键部署节点只按托管节点导出一次 |
| `/etc/homenet-export/status.v1.json`（0600） | 状态（homenet.node-status v1）：名称、协议、端口、是否共享、内核版本、容器状态、来源、防火墙类型、可接管的一键部署节点；**不含任何凭据** |

路由器的只读拉取在读取导出后再读取状态文件（可选；缺失或格式不对时不显示，不影响导出）。

## 控制台

「维护与同步」中每台 VPS 下有「托管节点」：列表显示状态、端口、是否共享、内核版本、是否为接管；操作有新建、编辑、删除、还原、升级内核、接管已有节点、安装 Docker，每次都需要输入一次性 PAT。路由器具备 `vps_nodes` 能力时，「一键部署」按钮打开同一个新建节点表单。

## 测试

- `tests/test_vps_node_manager.py`：脚本在测试模式下（`HOMENET_NODES_FAKE=1`，docker / 防火墙 / systemd 调用只记录不执行）的参数校验、共享端口配置、端口冲突、防火墙开关、导出与状态文件、权限、锁、接管与还原、依赖检查。
- `internal/nezha/nodes_test.go`、`deps_test.go`：路由器侧封闭参数、命令模板、结果解析、依赖缺失原因。
- Playwright：控制台新建 / 升级 / 删除。
- 实机：v2.3.0 在测试 VPS（Debian 12，ufw）上经测试路由器验证了全部操作、共享端口上多个节点的连通、两种接管与还原；firewalld / nftables / iptables 分支、`install-docker` 的实际安装、arm64 VPS、第三方面板识别尚未实机验证（NOT_TESTED）。
