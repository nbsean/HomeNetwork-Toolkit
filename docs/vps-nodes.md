# VPS 节点管理：`task_start_vps_nodes`

v2.3.0 起，路由器经哪吒（Nezha V2 MCP）统一管理 VPS 上的**全部**代理节点：HomeNet 用 Docker 或 systemd 部署的，以及第三方面板、脚本或手工部署的。控制台对每台 VPS 只有一个节点列表，每个节点能做什么、新建和编辑表单有哪些字段，都由 VPS 上报，界面按上报内容生成。每次操作都使用**一次性部署 PAT**（只在内存中传递，任务结束即可在面板吊销）；日常状态由只读 PAT 的定时拉取读取。

VPS 侧脚本是 [`vps/node-manager.sh`](https://github.com/nbsean/HomeNetwork-Toolkit/blob/main/vps/node-manager.sh)，随 `homenet` 包安装在路由器的 `/usr/share/homenet/vps/`。每次节点管理任务只上传 node-manager.sh。VPS 在暂存目录校验 SHA-256 后安装并执行。

## 旧版本兼容状态盘点与前置迁移

这两件工具随源码提供。在路由器上用 `sh compat-router.sh` 逐个调用 `homenet backup verify`。输出区分已验证清单、缺少清单的旧快照和验证失败的快照。保留旧归档和最后一个能恢复它的版本，在正常系统上创建新基线并演练恢复。旧文件名本身不能判断格式。

**无清单旧备份的文件取回**。v3.0.3 的 `backup verify` 可以识别这类备份，正式回滚命令要求有清单。需要取回旧文件时，在断网的一次性 Linux 环境使用 v1.6.0 的 homenet，保留归档及同名 `.sha256` 原件。将副本放在私有目录，只向新建的空目录写入。下面的两次调用分别检查和提取，输出可能包含本地文件名，请留在本机。

```sh
set -eu
umask 077
backup_dir=/work/backup-copy
archive="$backup_dir/openclash-backup-example.tar.gz"  # 替换为实际副本
dest=$(mktemp -d)
./homenet-v1.6.0 __engine safe-restore "$backup_dir" "$archive" "$dest" --dry-run
./homenet-v1.6.0 __engine safe-restore "$backup_dir" "$archive" "$dest"
```

取回后按需核对和迁移文件。无清单备份无法证明当时的完整系统状态。已验证的 v1.6.0 源码提交为 `9d7ef8f66c6d89d43478c1df3c16216621b04593`。

先确认所有能管理这台 VPS 的路由器均报告 `node_manager directory_mount_capable`。旧管理器下一次执行节点操作可能重建单文件挂载。

在每台 VPS 上复制本版本的 `scripts/compat-vps.py`，先运行：

```sh
python3 compat-vps.py check
```

`front file` 表示旧单文件挂载，`front directory` 表示目录挂载。旧一键部署记录只报告文件名，须逐个确认是否仍在使用。离线 VPS 应登记为「未检查」。路由器快照和 VPS 盘点均不会识别外部脚本是否仍省略 RPC 的 `generation_id`，需要另外核对调用方。检查返回 2 表示有未确认项，执行错误也应按未检查处理。

对正在运行的标准 HomeNet 单文件前置，在维护窗口使用 [v3.0.3 的迁移脚本](https://github.com/nbsean/HomeNetwork-Toolkit/blob/v3.0.3/scripts/compat-vps.py)。把它保存为 `compat-vps-3.0.3.py`，然后执行：

```sh
sudo python3 compat-vps-3.0.3.py migrate-front
python3 compat-vps.py check
```

工具取得节点管理锁，核对 HomeNet 标签、实际挂载、固定镜像和配置文件，保留原容器并用同一镜像启动目录挂载的新容器。两代 Nginx 通过原配置的 `reuseport` 短暂共同监听，检查新 worker 和配置成功后才停止旧容器。Docker 给旧连接最多 30 秒退出，长连接可能需要重连。新实例启动失败会恢复旧容器名；若执行中断，用同一命令重试，中间状态由旧容器 ID 核对。迁移后再次运行会检查当前实例并退出。用已有客户端核对代理认证和转发，再记录盘点结果。

## 支持的系统与依赖

- **系统**：Debian、Ubuntu（使用 systemd）。
- **依赖**：`python3`（≥ 3.7，仅标准库）、`iproute2`（`ip`、`ss`）、`openssl`；Docker 只在 Docker 方式和接管时需要，宿主机方式不需要（v2.4.0 起）。
- **自动安装**：在 Debian / Ubuntu 上，缺少的依赖会自动安装；Docker 从 Docker 官方软件源安装（校验签名）。首次安装 Docker 可能超过单次执行时限，此时重试即可，会接着装完。
- **其他系统**：列出缺少的依赖，以退出码 10 结束，**不做任何改动**。路由器显示「VPS 缺少依赖：…（未做任何改动；安装后重试）」，结果码为 `missing_dependency:<名称,…>`；手动安装后重试。

## 节点来源

| 来源 | 说明 |
|---|---|
| Docker | 本脚本创建，每个节点一个容器，镜像按校验值固定 |
| 宿主机 | 本脚本以 systemd 服务直接运行在系统里的节点（v2.4.0 起，六种协议，不需要 Docker） |
| 第三方 | 「识别已有节点」找到的节点：第三方面板、脚本、手工部署，或别人的 Docker 容器 |

第三方节点按**运行它的程序**分组（一个 systemd 服务、一个容器或一个进程）。同一组里的节点只能一起接管、一起停用或一起还原；操作前，界面会列出受影响的全部节点。

## 操作

| 操作 | Docker | 宿主机 | 第三方 |
|---|---|---|---|
| 新建 `add` | `--method docker`（默认） | `--method host`：六种协议都可以，同一协议可建多个，每个节点单独端口（必填，不能用共享端口） | — |
| 编辑 `edit` | 直接修改（端口、SNI、回落目标、地区，或更换凭据） | 直接修改服务，新设置起不来时恢复原设置 | 先提示，整组接管进 Docker，再修改 |
| 删除 `remove` | 删除容器与配置 | 停止并删除服务与配置，关闭它的端口 | 运行中的组：提示后**停用**整组（服务停止并禁止开机启动 / 容器停止并取消自动重启 / 进程结束；**不删除任何文件**）。已停用的记录（v2.4.3 起）：可再次点删除以移除该条记录，并一并移除路由器上已导入的同名节点（仍被落地池引用的会保留并提示） |
| 接管 `takeover` | — | — | 整组重建进 Docker，原程序停用但保留 |
| 还原 `restore` | 被接管的节点：删除托管容器，重新启动原服务 / 容器 / 进程 | — | 停用的组：重新启动 |
| 升级 `upgrade` | 逐个用本版本固定的镜像重建并检查端口，失败的退回原镜像 | 逐个换上本版本固定的内核并检查端口，失败的退回原内核 | — |
| `front --port P` | 共享端口（默认 443），只在没有节点共享当前端口时可改 | | |

- **控制台表单（v3.0.1 起）**：
  - 编辑节点时「地区」默认**保持原地区**，仅明确选择新地区时才提交；
  - 端口仅接受 **443 或 1024–65535**，填错时弹窗内即时提示并保留已填内容；空编辑不启动任务。
- **删除按钮语义（v3.0.1 起）**：按后果显示为「删除节点」（Docker / 宿主机）、「停用服务／整组」（运行中第三方）、「移除记录」（已停用第三方记录），确认框标题同步体现；宿主机节点删除时会说明路由器上已导入同名节点是否保留。
- **删除时路由器同步**：VPS 上删除或停用的节点，路由器已导入的同名节点一并删除；仍在落地池中的保留并提示。之后需执行「检查并生效」。
- **接管（Takeover）**：
  - 在 VPS 本机读取原配置（**私钥、证书不离开 VPS**），沿用原端口、原名称与原凭据重建为托管容器，路由器侧已导入节点无需修改；
  - 因共用原端口，会**先停止原程序**再启动容器并校验端口（期间短暂中断）；**失败时自动删除容器并重启原程序**。
- **不能接管的情况**（仅可停用，界面会显示原因）：
  - 原程序里单个节点配置了多个用户（托管节点为单用户，接管会丢失其他用户；v2.3.2 起）；
  - 同程序内包含不支持的节点类型；
  - VMess 的 TCP / HTTP 伪装或 TLS 写法；
  - Reality 回落目标只写了端口。
- **第三方特殊场景**：
  - **面板管理节点**：第三方面板可能会把停用的程序重新拉起或覆盖配置；
  - **普通进程**（非 systemd / 非容器，如 `nohup`）：还原时在后台重启，系统重启后不会自启。
- **封闭参数校验**：路由器与 VPS 双端按相同规则校验：
  - 节点名 `^[a-z0-9_]{1,24}$`；端口 `443` 或 `1024–65535`；
  - `sni` / `host` 与 Hysteria2 自定义 SNI 规则一致；`dest` 为 `主机:端口`；
  - `vless-ws-tls` 与 `vmess-ws` 的 `path` 留空时自动生成 `/<8位十六进制>` 随机路径（v2.4.3 起）。

## 协议与端口（Docker 方式）

| 协议 | 内核 | 端口 |
|---|---|---|
| `vless-reality` | Xray | 可共享（按 SNI 分流） |
| `vless-ws-tls`（WS / XHTTP，需自有域名证书） | Xray | 可共享 |
| `anytls` | sing-box | 可共享；没有自有证书时用自签证书并固定指纹 |
| `hysteria2` | Xray | UDP；自签证书并固定指纹 |
| `vmess-ws` | Xray | 必须单独端口 |
| `ss2022` | sing-box | 必须单独端口；路由器暂不能把它作为自建节点导入，只在列表中显示 |

- **共享端口**：一个 nginx 容器（`hn-front`，stream 模块的 `ssl_preread`）监听 TCP 共享端口，只读取 TLS 握手中的 SNI 并转发到各节点的本机端口，**不解密流量**。同一共享端口上的节点 SNI 必须不同。UDP 端口与 TCP 端口互不冲突。
- **未登记的域名**：共享端口收到未登记域名（或不带域名）的连接时，如果有 Reality 节点在共享这个端口，就转给它（Reality 会把这类连接原样转给伪装网站，保持伪装效果）；没有时直接断开，以免转给证书对不上的节点。
- **伪装目标在 CDN 上**：新建或修改 Reality 节点后，VPS 会探测一次伪装目标响应头，命中常见 CDN（Cloudflare / CloudFront / Fastly / Akamai / G-Core / Bunny）时提示更换（仅提示不拦截）。因为 Reality 会原样转发非客户端流量，目标在 CDN 上时可能被借用中转同 CDN 其他站点（实测 `www.microsoft.com` 亦走 Akamai）。
- **固定镜像**：Xray 26.11.9、sing-box 1.14.5、nginx 1.28，按多架构镜像索引 sha256 固定（amd64 / arm64），随 HomeNet 版本更新；「升级内核」即切换至当前版本固定镜像。
- **自有域名证书**：容器只读挂载 `/etc/homenet-xray/tls/`（不复制）并打标 `homenet.cert=<域名>`。`acme-renew.sh` 续期后**不重启容器**（v2.3.2 起）：sing-box 立即生效，Xray 一小时内重载（续期时旧证书仍有约 30 天有效期，2026-12-07 实机验证）。

## 宿主机方式（v2.4.0）

- **运行方式**：每节点一个 systemd 服务 `homenet-node-<名称>.service`，配置在 `/etc/homenet-nodes/<名称>/config.json`，启用 `NoNewPrivileges`、`ProtectSystem=full`、`ProtectHome`、`PrivateTmp`。
- **内核安装**：Xray 26.11.9 与 sing-box 1.14.5（与 Docker 同版，支持 x86_64 / aarch64），从官方 GitHub Release 下载并校验 sha256（不符不做改动），装在 `/usr/local/lib/homenet-nodes/<内核>-<版本>/`；同版本只下一次，不再使用的旧版本自动清理。
- **端口**：每个节点单独端口，不使用共享端口（共享端口的 SNI 分流只在 Docker 方式下提供）。防火墙规则和 Docker 节点一样自动放行、删除时关闭。
- **证书**：Hysteria2、AnyTLS 默认自签证书并固定指纹；VLESS+TLS 和带自有域名的 AnyTLS 直接读取 `/etc/homenet-xray/tls/` 里的证书，续期后不重启（内核自己重新读取）。
- **升级**：「升级内核」时，新版本起不来就换回原版本，原版本在新版本确认运行后才删除。
- 升级前用 v3.0.3 核对旧版一键部署节点及其已接管记录。先建好替代节点，验证路由器能连通，再用旧版本清理旧节点。仍有旧记录时，新管理器会停止并提示迁移。

## 防火墙

- **只改自己加的规则**：只增删 node-manager 自己添加的规则（Docker 和宿主机节点的端口）：
  - ufw 规则带注释 `homenet:<端口>/<协议>`；
  - nftables 放在独立的 `inet homenet` 表；
  - iptables 规则带同样的注释；
  - 另在 `/etc/homenet-nodes/fw-<端口>-<协议>` 记录归属。firewalld 没有注释，只靠这份记录判断。
- **已放行的端口**：如果端口已有其他规则放行，不新增规则，删除节点时也不会动那条规则。
- **共享端口**：最后一个使用它的节点删除后才关闭。
- **从不改动**：SSH 以及任何不是本脚本添加的规则；第三方节点的规则也不动。
- **云安全组**：云厂商控制台的安全组在 VPS 之外，结果中以 `cloud_firewall_hint`（如 `443/tcp`）提示需要放行的端口。

## 文件

| 路径 | 内容 |
|---|---|
| `/etc/homenet-nodes/nodes.json`（0600，目录 0700） | Docker 和宿主机方式的节点、被接管 / 停用的组，**含凭据，只留在 VPS** |
| `/etc/homenet-nodes/<名称>/` | 各节点的配置（Docker 节点只读挂载进容器；宿主机节点由服务直接读取） |
| `/etc/systemd/system/homenet-node-<名称>.service` | 宿主机方式节点的服务（v2.4.0） |
| `/usr/local/lib/homenet-nodes/<内核>-<版本>/` | 宿主机方式使用的 Xray / sing-box（校验后安装） |
| `/etc/homenet-nodes/front/nginx.conf` | 共享端口的 SNI 分流配置 |
| `/var/lib/homenet-deploy/discovered-owners.json`（0600） | 识别时记录的节点归属（服务 / 容器 / 进程、配置文件位置），**只留在 VPS，不含凭据** |
| `/etc/homenet-export/nodes.v1.json`（0600） | 客户端导出（homenet.node-export v1）：当前管理的节点，每个节点只出现一次 |
| `/etc/homenet-export/status.v1.json`（0600） | 状态（homenet.node-status v2）：全部节点的来源、协议、端口、状态、分组、可用操作和不可用原因，第三方节点的分组，以及新建和编辑表单；**不含任何凭据** |

路由器的只读拉取在读取导出后，再读取状态文件。状态文件按封闭规则校验：表单字段只能是路由器认识的类型（`name region port host dest path enum flag`），出现其他类型就整个文件不用。状态文件缺失或无效时不显示节点列表，不影响导出。

## 控制台

「维护与同步」每台 VPS 下有一个节点列表：每行显示状态、来源、协议、端口、是否共享、内核版本、是否已导入，以及该节点可用的操作（不可用的操作置灰并显示原因）。「新建节点」先选部署方式（Docker 默认，或宿主机），再选协议，字段由 VPS 上报。对第三方节点操作前，会提示这不是 HomeNet 部署的节点，并列出同组的全部节点。

自 v2.3.1 起，`homenet-web` 依赖 `homenet (>= 2.3.0)`，已移除针对旧版后端的独立部署、清理弹窗与旧版识别列表；v2.3.2 起依赖 `homenet (>= 4.0.0)`（控制台用到 `nezha_status` 里导出节点的端口与导入标记）。

## 尚未实现

- **自有域名证书按域名隔离**：现在使用自有域名证书的 Docker 节点把整个 `/etc/homenet-xray/tls/` 只读挂进容器，同一台 VPS 上有多个自有域名时，一个容器能读到其他域名的证书和私钥（这些都是这台 VPS 自己的证书）。计划改为每个域名一个子目录（`tls/<域名>/`），容器只挂自己的子目录：
  - 不能只挂单个文件：续期是「新文件改名替换」，单文件挂载会一直看到旧文件，节点就不会自动换用新证书；
  - 需要同时改 `acme-renew.sh`、`node-manager.sh` 的证书路径，并把已部署 VPS 上的证书迁移到子目录（含回滚）。
  等有多个自有域名同机的实际需求时再做。

## 测试

- `tests/test_vps_node_manager.py`：脚本在测试模式下（`HOMENET_NODES_FAKE=1`，docker / 防火墙 / systemd / 软件包调用只记录不执行）的参数校验、共享端口配置、端口冲突、防火墙开关、导出与状态文件、权限、锁、宿主机节点的接管 / 编辑 / 删除 / 还原、宿主机方式新建、第三方分组的接管 / 停用 / 还原、只能停用的组、表单字段类型、依赖检查，以及脚本只含可打印 ASCII。
- `tests/test_vps_discover_script.py`：识别结果和归属记录、跳过 HomeNet 自己的容器、依赖检查。
- `internal/nezha`（`nodes_test.go`、`status_test.go`、`deps_test.go`）：路由器侧封闭参数、命令模板、结果解析、状态文件校验、依赖缺失原因。
- Playwright：统一列表、从 VPS 获取的新建表单、第三方节点的分组提示、编辑 / 删除 / 还原 / 导入。
- 实机（v2.3.0，测试 VPS：Debian 12、ufw；测试路由器；以下都是在当前代码上测的）：
  - Docker 方式与宿主机方式新建；宿主机节点的接管（接管后路由器已导入的节点不用改仍连通）、接管后编辑、还原、删除；
  - 第三方节点（一个 Docker 容器运行的节点）：编辑时整组接管（接管后连通）、还原（原容器重新运行并恢复自动重启）、删除 = 停用（容器停止、取消自动重启，文件不动）、再还原；
  - 第三方面板（一个真实面板，测试后已删除）上的两个节点按同一组接管、停用、还原；
  - 共享端口：未登记域名在有 Reality 时由 Reality 应答（返回伪装网站的证书），没有 Reality 时连接被断开；
  - 伪装目标的 CDN 检查：`www.microsoft.com`（Akamai）、`www.cloudflare.com`（Cloudflare）、`www.amazon.com`（CloudFront）被识别，`www.apple.com`、`dl.google.com` 未识别为 CDN；
  - 自有域名证书原地挂载（严格 TLS 校验通过）；按续期的方式替换证书文件（不向证书机构申请）后，sing-box 节点立即、Xray 节点在一小时内换用新证书，两个容器都没有重启，65 分钟里端口一直在监听；
  - Debian 12 和 Ubuntu 24.04 精简容器中自动安装依赖；Alpine 上列出缺失项并以 10 退出。
- **尚未实机验证**（NOT_TESTED）：firewalld / nftables / iptables 分支、在全新 VPS 上自动安装 Docker、arm64 VPS、由 systemd 服务或普通进程（nohup 等）运行的第三方节点的停用与还原（测试模式已覆盖）。
