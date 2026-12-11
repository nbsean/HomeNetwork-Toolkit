# 更新记录

## 3.0.3（2026-12-11）

三个 IPK 的版本均为 `3.0.3-1`。本版随源码提供两件兼容状态盘点工具，升级 IPK 后可在维护窗口单独执行前置迁移。

- 路由器上的 `scripts/compat-router.sh` 检查节点管理器是否支持目录挂载，并验证本地快照的受管清单。
- VPS 上的 `python3 scripts/compat-vps.py check` 检查前置挂载和旧一键部署记录。`migrate-front` 将标准单文件挂载迁移到目录挂载，验证新实例后再停止旧实例。旧连接最多有 30 秒退出时间。
- 测试 VPS 完成实际迁移，重复执行保持容器 ID；迁移期间原 443 入口 30/30 次探测正常，随后经 VLESS/XHTTP 转发 3/3 成功。独立容器验证了端口绑定失败时的恢复。

## 3.0.2（2026-12-11）

包版本：`homenet` 3.0.2-1，`homenet-web` 3.0.2-1，`luci-app-homenet` 3.0.2-1。升级不重启代理插件与 dnsmasq；相对 3.0.1 没有破坏性变更。

修复共享端口 Nginx 前置容器在无关节点变更或路由变化时被强制重建断流的问题，补齐前端端口格式与订阅读数边界保护，并完成 v3.0.1 之后的文档与代码清扫。

### 修复

- **保留共享 Nginx 前置连接（[PR #175](https://github.com/nbsean/HomeNetwork-Toolkit/pull/175)）**：
  - 独立端口节点的新建、编辑与删除不再重建 `hn-front`：当运行中的前置容器使用固定镜像且挂载配置与目标一致时直接复用现有容器。
  - 新建的 `hn-front` 改为挂载配置目录（`homenet.front.mount=dir`）；共享 SNI 路由变化时先写入 `pending.conf` 并通过 `nginx -t` 校验，再原子替换 `nginx.conf` 并执行 `nginx -s reload` 平滑重载（不断开既有 TCP 流）。旧版单文件挂载容器在配置未变时继续复用，首次变更配置时平滑重建一次。
- **订阅状态读数与过期提示一致性（[PR #174](https://github.com/nbsean/HomeNetwork-Toolkit/pull/174)、[PR #175](https://github.com/nbsean/HomeNetwork-Toolkit/pull/175)）**：
  - 后台 45 秒轮询与任务完成后的全量刷新共用 `subRecordRead` / `subResetReads`：任何读取失败均保留最近一次成功读数与时间戳，恢复后清除过期提示，退出登录清空缓存。
  - 线路页重绘或切换页面后保留「当前显示的是 HH:MM 读取的状态」提示；初始即不可用（`available: false`）时不再误显示上次读取时间。
- **端口校验严格匹配路由器（[PR #174](https://github.com/nbsean/HomeNetwork-Toolkit/pull/174)）**：前端端口输入框改为先校验纯十进制整数 `/^[1-9][0-9]{2,4}$/`，拦截 `8443.5`、`0443`、`1e4`、`0x1bb` 等非规范写法，避免填完一次性 PAT 后才被后端拒绝。

### 清理与文档

- **清理残留的一键部署死代码与测试桩（[PR #170](https://github.com/nbsean/HomeNetwork-Toolkit/pull/170)）**：移除 `v3.0.0` 退役空模式部署后不可达的 `finishDeploy`、`pullBudget`、`DeployResult`、`deployImport`、`protocols.go` 废弃校验表与 `mock-transport.js` 死分支。
- **文档与控制台截图刷新（[PR #170](https://github.com/nbsean/HomeNetwork-Toolkit/pull/170)、[PR #173](https://github.com/nbsean/HomeNetwork-Toolkit/pull/173)）**：更新 4 张新版控制台截图；全面拆分 `docs/*.md` 超长段落与大表格，补齐 VitePress 提示框，并修正 `docs/getting-started.md` 手动校验命令的旧版本号与 `docs/vless-ws-tls.md` 的旧契约编号。

### 测试与验证

- 新增 Python 用例覆盖独立端口不触发 `hn-front` 重载、共享路由变化走 `nginx -t` + `nginx -s reload` 不重建容器；新增 Playwright 用例覆盖非规范端口、重绘与任务刷新保留订阅旧读数及初始不可用不误报时间。
- 测试路由器控制台实机验证部署/修改/删除独立端口 SS2022 节点，并行探测 443 入口 46/46 正常且 `hn-front` 容器 ID 未变；独立 Nginx 容器实测路由变更不断开已有 TCP 流。

## 3.0.1（2026-12-11）

包版本：`homenet` 3.0.1-1，`homenet-web` 3.0.1-1，`luci-app-homenet` 3.0.1-1。升级不重启代理插件与 dnsmasq；相对 3.0.0 没有破坏性变更。

修复 v3.0.0 控制台里几处会误导操作的地方；同时包含 v3.0.0 之后合入 `dev`、尚未发布的订阅轮询与文档/CI 改进。

### 修复

- **编辑节点不再顺手改地区**：编辑弹窗与新建共用同一套表单，地区下拉默认选「美国」，只改端口也会提交 `region=US` 并覆盖节点地区；对要接管的第三方节点，空编辑还会因此进入接管流程。现在编辑默认「保持原地区」，只有明确选择才提交地区；新建仍默认美国。空编辑会正确提示「没有要修改的内容」，不启动任务。
- **端口校验与路由器一致**：网页原来接受 1000、1023、65536、99999，填完一次性 PAT 才被后端拒绝。弹窗现在只接受 443 或 1024–65535，提示「请输入 443 或 1024–65535」，焦点回到端口框并保留本次输入；新建与编辑相同。
- **读取失败不再静默显示旧数字**：路由页连续两次读取订阅状态失败时保留上次读数，并在订阅区显示「当前显示的是 HH:MM 读取的状态」，恢复后自动消失；45 秒轮询与空闲暂停逻辑不变。
- **三种删除说清后果**：行内按钮与确认标题按后果改为「删除节点」（Docker/宿主机）、「停用服务／整组」（运行中的第三方）、「移除记录」（已停用的第三方记录）；宿主机删除提示补上落地池引用的保留条件，与 Docker 一致。

### 其他（v3.0.0 之后合入 dev 的改动）

- 订阅轮询健壮性：标签页隐藏超过 4 分钟后返回立即刷新；无用户活动 4 分钟暂停轮询，让 rpcd 的 5 分钟空闲会话正常超时；后台静默读取遇到 `E_AUTH` 不再弹重新登录；会话纪元保护避免旧会话的在途响应关掉新会话的轮询。
- 文档与 CI：v3.0.0 文档对齐（控制台、节点、路线图、合约说明），docs 工作流支持 PR 触发并修复 Pages 读取权限，新增死链检查；四个 GitHub Actions 依赖升级（upload-pages-artifact、configure-pages、download-artifact、deploy-pages），新增 dependabot 配置。

### 体积

- `homenet` arm64 5,243,042 字节（不变）、amd64 5,636,258 字节（不变）；arm64 预警线维持 5,275,810 字节。
- IPK：c53 2,239,491、neon 2,239,497、generic 2,239,485、x86_64 2,470,295 字节（版本号字符串变长，与 3.0.0 的差异在 40 字节内）。
- 控制台实际打包 `www/` 314,419 字节（上限 327,680，余量 13,261）。

### 测试

新增 Playwright 用例覆盖：只改端口不发地区、空编辑不启动任务、明确选地区才发、端口边界与焦点/保留输入、三种删除文案与落地池提示、连续两次读取失败的状态提示与恢复。web 单测 42、Python 253、Playwright 149、提交前检查通过。

## 3.0.0（2026-12-11）

包版本：`homenet` 3.0.0-1，`homenet-web` 3.0.0-1，`luci-app-homenet` 3.0.0-1。`homenet-web` 仍依赖 `homenet (>= 2.3.2)`，`luci-app-homenet` 仍依赖 `homenet (>= 2.1.0)`。升级不重启代理插件与 dnsmasq。

这是**破坏性版本**：撤销了 v2.x 的「一键部署」创建入口。控制台管理节点、识别已有节点、证书续期、LuCI 1 都不受影响。

### 移除（破坏性）

- CLI `homenet vps deploy` 与 RPC `task_start_vps_deploy` 一起移除；`homenet vps discover` 保留。用旧命令建节点的脚本或习惯需要改为控制台「节点管理」新建（Docker 或宿主机方式）。
- `vps/deploy-node.sh` 只保留 `--remove` / `--uninstall` 两个清理模式：删除创建节点、生成密钥/证书、写配置与单元、写导出等代码，脚本 1122 → 497 行（49,660 → 20,541 字节，−58.6%）。它仍随包发布，路由器删除旧的一键宿主机节点时仍会上传并执行它。
- 对旧创建参数、无参数或未知参数，脚本现在**明确失败**（非零退出并提示入口已退役），不再静默返回成功。
- 清理 RPC `task_start_vps_cleanup` 只接受 `remove` / `uninstall`；任务请求的模式只允许 `remove` / `uninstall` / `renew` / `discover` / `nodes`，空模式与未知模式一律拒绝。
- 控制台/`list` 合约中的方法数由 32 降为 31（`homenet-web-admin` 组 17 → 16）。

### 保留

控制台节点新建与删除、Docker / 宿主机节点管理、`discover`、自有域名证书续期、LuCI 1、共享的上传/校验/执行流程、`node-manager remove` 与旧 `--remove` / `--uninstall` 清理路径。

### 体积

- `deploy-node.sh`：49,660 → 20,541 字节（gzip 16,248 → 7,079）。
- `homenet` arm64 5,243,042 字节（不变）、amd64 5,652,642 → 5,636,258 字节；arm64 预警线维持 5,275,810 字节。
- IPK 各架构约小 15.7 KB。

### 测试

清理路径改用冻结的 `tests/fixtures/deploy-node-2.4.5.sh` 构造 v2.4.5 状态、由新脚本执行删除/卸载；新增「旧创建参数必须失败且不改文件」「清理 RPC 拒绝非清理模式」回归。Go 全通过、Python 253、前端 40、Playwright 142、提交前检查通过。

## 2.4.5（2026-12-10）

包版本：`homenet` 2.4.5-1，`homenet-web` 2.4.5-1，`luci-app-homenet` 2.4.5-1。`homenet-web` 仍依赖 `homenet (>= 2.3.2)`，`luci-app-homenet` 仍依赖 `homenet (>= 2.1.0)`。升级不重启代理插件与 dnsmasq。

### 订阅面板自动刷新

- 「线路与分流」页的订阅状态（节点数 / 在线数、更新时间、已用流量、到期预警）不再停留在打开页面那一刻：页面可见时每 45 秒重读一次 `sub_status`，只读、不触发任何任务；有任务在跑、标签页隐藏、离开该页、未登录或草稿未就绪时跳过；读取失败保留上一次的数字；退出登录停止、同一标签页重新登录后恢复。
- 顺带修掉三处会让刷新永久停住的情况：一次「状态暂不可读」不再让后续轮询全部失效；首次读取失败后状态行仍然存在，恢复后能自动补上；退出再登录后轮询会重新启动。
- 数据新鲜度的上限仍由内核决定：健康检查每 10 分钟、订阅每 24 小时拉取一次（或点「立即更新」）。面板现在跟的是这个节奏，而不是页面加载时的快照。

### 节点管理：按需上传旧部署脚本

- 读取节点列表、新建、编辑、接管、还原、前端端口、升级等操作，现在只上传 `node-manager.sh`；只有**删除**节点时才额外上传旧的一键部署脚本 `deploy-node.sh`（删除旧的一键宿主机节点需要它）。每次受影响的节点操作少一次 MCP 写入、少传 49,660 字节脚本正文（gzip 约 16.2 KB）。
- 脚本缺失时的提示可区分且可操作：缺少节点管理脚本（`script_missing`）与缺少删除所需的旧部署脚本（`companion_missing`）分别提示「路由器无法读取本次操作所需的脚本」/「路由器无法读取删除操作所需的 deploy-node.sh」，都建议重新安装 `homenet` 包——不再建议先接管节点（删除在 VPS 判定来源之前就需要这个脚本，接管并不能绕过）。
- 文档「VPS 节点管理」写明节点任务通常只上传 `node-manager.sh`、删除时额外上传 `deploy-node.sh`。

### 体积

`homenet` 与 2.4.4 相同：arm64 5,243,042 字节、amd64 5,652,642 字节（Go 1.26.11），arm64 预警线维持 5,275,810 字节；`homenet-web` 打进包 311,607 字节（上限 327,680）。

## 2.4.4（2026-12-10）

包版本：`homenet` 2.4.4-1，`homenet-web` 2.4.4-1，`luci-app-homenet` 2.4.4-1。`homenet-web` 仍依赖 `homenet (>= 2.3.2)`，`luci-app-homenet` 仍依赖 `homenet (>= 2.1.0)`。升级不重启代理插件与 dnsmasq。

### 节点管理（修复 2.4.3 的回归）

- **停用记录不再被一次状态刷新误清**：停用第三方节点后，凡会执行 `node-manager.sh list` 的动作（例如再次「识别已有节点」、新建节点前的首次读取）都可能把停用记录当成「原程序已重新运行」而删除，导致「还原」入口消失、而程序其实还停着。现在停用会记录时间，只有**归属文件晚于停用时间**（说明之后真的跑过一次识别）**且**对应程序确实在运行时才清除记录。
- **归属文件时间语义**：移除其他节点记录时会重写归属文件，但不再改动它的修改时间（该时间代表「最近一次识别」），避免连带清掉别的停用记录。
- **进程型归属的存活判断**：普通进程只有 PID，PID 可能被复用；现在还会核对 `/proc/<pid>/cmdline` 里是否仍是该程序类型（xray / sing-box），systemd 与 Docker 归属沿用各自的状态查询。

### 界面文案

- 已停用节点的「删除」确认框现在说明真实结果：只移除停用记录、不启动原程序、不删文件；路由器上已导入的同名节点若仍被落地池引用会保留并提示。

### 体积

与 2.4.3 相同：`homenet` arm64 5,243,042 字节、amd64 5,652,642 字节；arm64 预警线维持 5,275,810 字节。

## 2.4.3（2026-12-09）

包版本：`homenet` 2.4.3-1，`homenet-web` 2.4.3-1，`luci-app-homenet` 2.4.3-1。`homenet-web` 仍依赖 `homenet (>= 2.3.2)`，`luci-app-homenet` 仍依赖 `homenet (>= 2.1.0)`。升级不重启代理插件与 dnsmasq。

### 节点管理（VPS 与配置命名）

- **已停用的第三方节点可以直接删除**：只移除 HomeNet 的记录（含同组信息与残留的识别 / 所有者条目），不启动原程序、不删除任何文件；原程序以后重新运行时，下次「识别已有节点」会重新发现它并可以再次导入。
- **修复「还原」失败**：停用后如果又跑过一次「识别已有节点」，所有者映射会被重建，原来的「还原」会报「没有可还原的内容」。现在改为从停用记录本身反查分组，仍可正常还原并启动原服务。
- **同组多节点删除**：同一程序下的多个节点停用后，删除其中一个只移除该条记录，其余节点与「同组节点」计数保持正确；仅当最后一个记录被删除时才丢弃该分组。
- **过期的停用记录自动清理**：识别时若发现某停用分组对应的程序实际上已在运行，自动丢弃该记录，不再让节点卡在「已停用」。
- **WS 路径可以留空**：`VLESS + TLS（WS / XHTTP）` 与 `VMess（WS）` 的路径留空时由服务器生成随机的 `/<8 位十六进制>`；填写则按填写的使用。表单提示已更新为「路径（留空 = 自动生成）」。
- **配置里的代理名使用显示名称**：生成的 Mihomo 配置中，自建节点由 `US-Self-Direct-nz5f63b4c69d` 改为 `US-Self-Direct-<显示名称>`，与控制台显示一致，便于在内核后台辨认。重名、留空、与内部 id 相同或清理后为空的显示名称自动回退为内部 id；未设置显示名称的旧配置生成的字节不变。`-Self-Direct-` / `-Self-Relay-` 标记保留（探活日志与订阅排除依赖它们）。
- 停用节点那一行现在直接说明原因（原程序已停止，可还原或移除记录），删除确认弹窗也按停用状态给出准确说明。

### 文档与站点

- 刷新控制台截图（v2.4.2），文档站加入深色预览。
- 安装与校验命令改用 BusyBox 兼容写法（`sha256sum -c sha256sums --ignore-missing`）。

### 体积

与 2.4.2 相同：`homenet` arm64 5,243,042 字节、amd64 5,652,642 字节（Go 1.26.11，无变化）；arm64 预警线维持 5,275,810 字节。

## 2.4.2（2026-12-08）

包版本：`homenet` 2.4.2-1，`homenet-web` 2.4.2-1，`luci-app-homenet` 2.4.2-1。`homenet-web` 仍依赖 `homenet (>= 2.3.2)`，`luci-app-homenet` 仍依赖 `homenet (>= 2.1.0)`。升级不重启代理插件与 dnsmasq。

### 构建与安全

- **Go 1.26.11**：正式版改用 `golang:1.26.11-bookworm`（按摘要锁定）构建；Go 1.24 已不再提供安全修复。`govulncheck` 报告的可触达漏洞从 21 个降为 0 个（涉及 `archive/tar`、`crypto/x509`、`crypto/tls`、`net/http` 等）。`homenet` 源码与 2.4.1 相同。
- **体积**：arm64 5,111,992 → 5,243,042 字节（+131,050），amd64 5,460,152 → 5,652,642 字节（+192,490），全部来自工具链。硬上限由 5.25 MiB 提高到 5.5 MiB（5,767,168 字节），arm64 预警线按原规则更新为 5,275,810 字节（本版 arm64 + 32 KiB）。实机运行 `homenet status` 的内存峰值约多 2.6 MiB。
- **GitHub Actions** 全部锁定到提交哈希（Dependabot 每周更新）；`main` 分支禁止强推与删除。
- **VPS 安装 Docker 时校验软件源密钥**：`node-manager.sh` 只接受恰好一个完整公钥块、且主密钥指纹为 Docker 官方 `9DC8 5822 9FC7 DD38 854A E2D8 8D81 803C 0EBF CD88` 的密钥；拼接的第二个密钥块、块外内容、缺少结尾、校验和错误或非文本内容一律拒绝，不写入软件源、不安装（`docker_key_mismatch`）。下载只走 HTTPS（含重定向），失败时报 `docker_key_download_failed` 并清除半截文件。

### homenet-web（控制台布局）

- **概览**：运行状态卡分三行显示已运行时长、代理内核与 HomeNet 版本；内存卡显示内存溢出次数（大于 0 为红色徽章），内核日志读不到时显示「内存溢出记录不可读」，不再误报「无内存溢出」。
- **线路与分流**：常规设置、全局网络预设、自定义规则集收入「更多设置」分组，自建节点列表收入「自建节点明细」；这些卡片有未生效修改、或预检失败指向其中字段（含 Smart 内核不符）时「更多设置」自动展开并显示「有未生效修改」，手动收起后保持收起。
- **维护与同步**：「节点管理与同步」置顶并提供「面板设置」快捷入口；节点面板未配置（按已保存配置判断）时面板卡片置顶、「立即拉取状态」不可用；读取节点状态失败时如实提示并可重试。没有自有域名主机时证书卡片收入「更多维护项」。
- **外部回连**：没有入口时显示引导卡片与「+ 添加第一个入口」。
- **文案**：界面上的「VPS」统一为「服务器」，预设默认值改为中文描述。
- **修复**：退出登录会清除本次会话的页面状态（2.4.1 中「路由器上的配置已变化」询问与预检错误标记在重新登录后仍会生效）。

## 2.4.1（2026-12-08）

包版本：`homenet` 2.4.1-1，`homenet-web` 2.4.1-1，`luci-app-homenet` 2.4.1-1。`homenet-web` 仍依赖 `homenet (>= 2.3.2)`，`luci-app-homenet` 仍依赖 `homenet (>= 2.1.0)`。后端程序（`homenet`）与 2.4.0 完全一致；升级不重启代理插件与 dnsmasq。

### homenet-web（控制台交互与体验优化）

- **任务横幅与常驻摘要**：移除按超时时间估算的假百分比，执行中改用流动进度条、已耗时与最新日志行；结束态按成功 / 已恢复 / 失败明确着色。VPS 节点操作的关键结果（云安全组端口、Reality 伪装目标 CDN 提醒、路由器未同步、升级汇总及未恢复节点）在保留 Toast 的同时常驻任务条直至手动关闭，并按轻重区分琥珀黄提醒与红色故障。
- **草稿同步与防冲突保护**：重构任务回调为即时完成（`onDone`）与刷新完成（`onRefreshed`）两阶段，统一按任务 ID 拦截过期回调并丢弃乱序慢刷新响应。**同时修复 2.4.0 既有问题**：路由器端直接改动配置（如导入节点、删除 VPS 节点）后，若用户没有未保存草稿，前端自动同步最新配置，不再误报虚假改动或在点击「检查并生效」时把刚导入的节点覆盖删除；若用户有未保存修改而远端配置也已变化，保留草稿并明确提示核对。
- **概览页与线路页打磨**：路由器内存条在可用低于 48 MiB 时着色琥珀黄（提示测试版 / Smart 内核可能跳过能力预检）、低于 24 MiB 着色红色；审计明细按钮外显通过 / 告警 / 失败徽章；流量走向标签防中途折行；上游订阅行新增紧凑流量进度条；底部待应用操作条与卡片宽度对齐且不遮挡页面末尾内容；深色主题补充 `color-scheme: dark` 并提升深色危险按钮文字对比度（4.8:1）。
- **维护页与交互细节**：VPS 节点行重构为左侧元信息 + 右侧操作区，失败与 `cleanup_failed` 单独显示红色徽章；维护页拉取时间统一格式化；将 CA 指纹、地理数据更新、控制台入口、凭据四张低频卡片收入原生 `<details>` 折叠分组（状态仅存内存，不用浏览器存储）；「切换为纯自建」增加二次确认弹窗；自定义规则搜索框兼容中文输入法组词不打断拼音；「外部回连 → 客户端 YAML」新增一键复制（兼容局域网 HTTP）与本地下载 `.yaml`；所有弹窗支持 Tab 焦点循环与关闭后焦点还原。
- **界面文案与可读性优化**：清理概览、预检、订阅、凭据、接管等界面的内部接口名与技术代号（如 `task_start_*`、`secret_set`、`render_report`、`audit_v4`、`retry_after_s`、`relay_spof`），中英文词条全部同步。

### 文档与站点

- 同步更新 `README.md`、`README.en.md`、VitePress 文档站首页（`docs/index.md`）、快速上手（`docs/getting-started.md`，修正依赖版本号提示）与 `docs/homenet-web.md`。

## 2.4.0（2026-12-08）

包版本：`homenet` 2.4.0-1，`homenet-web` 2.4.0-1，`luci-app-homenet` 2.4.0-1。`homenet-web` 仍依赖 `homenet (>= 2.3.2)`，`luci-app-homenet` 仍依赖 `homenet (>= 2.1.0)`。升级不重启代理插件与 dnsmasq。

### VPS 节点：宿主机方式支持全部六种协议

- **不需要 Docker**：`node-manager.sh` 直接用 systemd 运行宿主机节点，每个节点一个服务 `homenet-node-<名称>.service`。
- **协议**：Reality、VLESS+TLS、VMess、Hysteria2 用 Xray 26.11.9，AnyTLS、SS2022 用 sing-box 1.14.5。同一协议可以建多个节点，每个节点单独端口（共享端口仍只在 Docker 方式下提供）。
- **内核**：从官方 GitHub Release 下载，按发布文件的 sha256 校验，对不上就不安装；同一版本只装一份，不再使用的版本自动删除。支持 x86_64 和 aarch64。
- **编辑**直接修改服务，新设置起不来就恢复原设置；**删除**会先确认服务已停止并取消开机启动，做不到就保留记录，提示重试；**升级内核**时只有确认服务确实运行的是新内核才算成功，否则退回原版本。
- **首次启动失败**：撤销这次新建的一切；连清理都没完成时，节点保留在列表里，显示「清理未完成」，只能删除，所用内核也保留到删除成功为止。
- **升级结果**：完成后汇总已升级、已回到原版本、失败的数量；有节点没能回到原版本时，任务算失败，控制台点出这些节点。
- 旧版一键部署（`deploy-node.sh`）的节点不受影响，照常工作。
- **全新 VPS**：还没有节点列表时，「新建节点」先用一次性 PAT 在 VPS 上读取一次节点情况和支持的协议（不改动任何节点），再打开新建表单。以前会提示拉取状态，但拉取拿不到表单，无法首次新建。
- **防火墙**：删除规则失败时保留归属记录，下次操作时重试；firewalld 分别核对永久规则和运行中的规则。

### homenet（路由器）

- **订阅缓存备份改按内核的结果**：「检查并生效」成功后，内核报告节点数大于 0 的订阅才备份它的缓存，YAML 和 base64 格式都一样；只在缓存不存在或为空时用备份恢复。以前按 YAML 格式猜测，base64 订阅从不备份，还可能在下次生效时被旧备份覆盖。
- **快照**：列表、清理和回滚只认 `openclash-backup-*` 命名的快照，目录里其他压缩包不会被列出或删除；手动清理删除失败会报错，「检查并生效」后的自动清理失败只记警告；先写校验文件再写快照；没有标记时回滚选最新的、带校验文件的快照。
- **上传大文件**：OpenWrt 自带的 curl 7.x 单行配置最多约 100 KB，VPS 脚本变大后上传会失败；大请求改为通过管道交给 curl，不进命令行、环境变量或文件，取消时也能及时返回。
- `nezha_status` 每次只读一次配置。

### homenet-web（控制台）

- 概览页显示检测到的代理内核，例如「Mihomo v1.19.34（正式版）」或「Mihomo Smart 测试版（版本号未知）」。
- 「内核版本过低或无法识别」的提示补充说明：测试版 / Smart 内核读不出版本号，路由器可用内存不足 48 MiB 时会跳过检查，也会出现这个提示。
- 宿主机节点显示内核版本，可以一键升级；去掉了维护页顶部总是打开第一台 VPS 的「+ 一键部署」，新建节点用每台 VPS 自己的「+ 新建节点」。

### 其他

- **安装包大小**：三个包的 `Installed-Size` 改为数据包解压后的字节数（与 OpenWrt 官方 `ipkg-build` 一致）；以前写的是 KiB，opkg 检查剩余空间时会低估 1024 倍。
- **文档**：新增「代理内核：正式版与 Smart 测试版」（区别、怎么选、切换顺序）；VPS 节点文档补充宿主机方式；路线图写明不做的事和暂缓的事。
- **体积预警线**：arm64 = 上一正式版的 arm64 大小 + 32 KiB（5,144,760 字节）。本版 arm64 为 5,111,992 字节（与 2.3.2 相同），amd64 为 5,460,152 字节。

## 2.3.2（2026-12-08）

包版本：`homenet` 2.3.2-1，`homenet-web` 2.3.2-1，`luci-app-homenet` 2.3.2-1。`homenet-web` 现在依赖 `homenet (>= 2.3.2)`（控制台用到新增的导出节点端口与导入标记），`luci-app-homenet` 仍依赖 `homenet (>= 2.1.0)`。升级不重启代理插件与 dnsmasq。

### 证书续期不再断网

- **Docker 节点**：`acme-renew.sh` 续期后不再重启使用该证书的容器。sing-box 在证书文件被替换后立即换用新证书，Xray 每小时重新读取一次（2026-12-07 实机验证 65 分钟：两个容器都没有重启，端口一直在监听）。
- **宿主机一键部署的 VLESS + TLS**：续期时服务还在正常提供旧证书，就不重启，只安装新证书；约 70 分钟后由一次性定时器 `homenet-acme-verify.timer` 运行 `acme-renew.sh verify`，确认服务已换用新证书。没换上的话才重启服务并检查，仍不通过则恢复旧证书。首次签发、以及服务连旧证书都没给出时，仍照旧立即重启并检查。实机验证：第 59 分钟换上新证书，检查通过，全程没有重启。
- 删除或卸载一键部署节点时，会一并删除这个定时器和保留的旧证书。

### homenet（路由器）

- **重复导入不再冲掉设置**：再次导入已有节点时，保留在路由器上设的中转方式、前置订阅和名称，只更新地区等来自 VPS 的信息。
- **「识别已有节点」先检查权限**：一次性 PAT 还需要 `nezha:server:read`，面板还需要提供 `fs.read`（用来读回识别结果）；不满足时在第一步就失败，不会在 VPS 上执行任何操作。
- `nezha_status` 的导出节点带上端口和是否已导入；节点任务结果多了 `router_synced`，表示路由器是否已拉取到 VPS 的最新结果。

### homenet-web（控制台）

- VPS 状态分为在线、离线、状态未知；未知时显示原因，例如「面板或 agent 拒绝读取文件」。以前未知会显示成离线。
- VPS 还没上报完整节点列表时，列出已知的节点（一键部署导出的、识别出来的）和「导入」按钮。v2.3.1 删掉旧的识别列表后，这种情况下识别到的节点没有导入入口。
- 节点操作完成、但路由器还没拉到最新结果时，会提示稍后点「立即拉取状态」。
- 接管的说明改为如实描述：先停止原程序，再在 Docker 里重建，期间节点短暂中断；新容器起不来时自动恢复原程序。

### VPS 节点管理（`node-manager.sh`）

- 第三方节点配置了多个用户时只能停用，不能接管或编辑；接管只能保留一个用户，以前会静默丢掉其他用户。
- Hysteria2 固定使用自签证书并固定指纹，不再使用同名的自有域名证书。以前会在保存状态后才导出失败（`KeyError('pin')`），续期还会让指纹变化。
- 编辑失败时，恢复原来的配置、容器和共享端口分流；更换凭据后回滚，也会恢复原来的自签证书，客户端固定的旧指纹仍然有效。编辑成功时容器只启动一次。
- 保存前先检查节点能否导出：编辑时在动正在运行的容器之前检查；新建时检查失败会删掉刚建的节点目录。
- 升级失败时，只有旧版本确实重新运行了，才报告「已回滚」。
- 操作锁改用进程结束（包括崩溃、断电）后自动释放的文件锁，并清掉旧版本留下的锁目录。
- iptables：IPv4 规则加失败会报错，并像其他防火墙一样记录规则归属。

### 其他

- **发版核对版本号**：发布流程在构建前检查标签版本是否和三个包的 6 处 `PKG_VERSION` 一致，不一致就失败。
- **体积预警只看 arm64**：预警线为 arm64 程序大小 5,111,992 字节；amd64 只检查硬上限 5,505,024 字节。本版 arm64 为 5,111,992 字节，amd64 为 5,456,056 字节。
- **文档**：新增「尚未实现」一节，记录自有域名证书按域名隔离的计划和原因。
## 2.3.1（2026-12-07）

包版本：`homenet` 2.3.1-1，`homenet-web` 2.3.1-1，`luci-app-homenet` 2.3.1-1。`homenet-web` 现在依赖 `homenet (>= 2.3.0)`（原为 `>= 2.1.0`），`luci-app-homenet` 仍依赖 `homenet (>= 2.1.0)`。升级不重启代理插件与 dnsmasq。

### homenet

- **修复**：VPS 上最后一个节点删除后，VPS 会删掉导出文件，路由器下一次拉取时把这当成读取错误：状态显示「未知」，旧的缓存也保留，已经删掉的节点仍然可以导入。现在只要哪吒 agent 明确返回「文件不存在」，就当作这台 VPS 没有节点：清掉缓存，状态显示在线。其他读取错误仍和以前一样保留上一次的结果。识别结果文件不存在时，原因也改为 `fs_read_not_found`。
- 代码整理，行为不变：
  - 列表判断改用标准库 `slices.Contains`；
  - 哪吒令牌格式只在一处定义；
  - 体积上限集中到 `scripts/size-limits.conf`；
  - 两套最终检查共用同一段体积检查（`scripts/size-gate.sh`）。

### homenet-web

- VPS 节点管理拆到单独的 `page-vps.js`。
- 去掉给没有 `vps_nodes` 能力的旧版路由器保留的界面：旧的一键部署弹窗、清理弹窗、单独的识别列表和导入弹窗，以及相应的请求代码和英文词条。所以 `homenet-web` 改为依赖 `homenet (>= 2.3.0)`。
- 安装后的网页体积从 304,834 降到 283,915 字节（上限 327,680）。

### 其他

- README：
  - 防火墙说明改为「VPS 节点管理只增删自己添加的节点端口规则，包括 Docker 和宿主机一键部署的节点」；
  - 共享端口写作「共享端口（默认 443）」；
  - 维护页截图换成带节点列表的。
- 程序体积：amd64 为 5,456,056 字节，正好等于预警线（硬上限 5,505,024 字节）。
## 2.3.0（2026-12-07）

包版本：`homenet` 2.3.0-1，`homenet-web` 2.3.0-1，`luci-app-homenet` 2.3.0-1（依赖仍为 `homenet (>= 2.1.0)`）。升级不重启代理插件与 dnsmasq。

### homenet

- **统一管理 VPS 上的全部节点**（新增管理任务 `task_start_vps_nodes {vps_id, action, options, deploy_pat}`，能力标志 `vps_nodes`，接口总数 31 → 32）：每次操作用一次性部署 PAT，把 VPS 脚本 `node-manager.sh` 和一键部署脚本一起上传（sha256 校验），以固定命令执行。说明见 `docs/vps-nodes.md`。
  - **节点来源**：HomeNet 用 Docker 部署的、一键部署在宿主机上的，以及第三方面板、脚本或手工部署的，都在同一个列表里。
  - **新建**：可选 Docker（默认）或宿主机两种部署方式。Docker 方式支持 VLESS-Reality、VLESS + TLS（WS / XHTTP）、AnyTLS、Hysteria2、VMess（WS）、Shadowsocks 2022，每个节点一个容器，镜像按校验值固定；宿主机方式沿用原来的一键部署。
  - **共享端口**：带 TLS 的节点可共用一个端口（默认 443，可改），由 nginx 只读 SNI 分流、不解密；未登记的域名在有 Reality 节点时转给它（保持伪装），没有时直接断开。
  - **编辑、删除、接管、还原**：
    - 宿主机和第三方节点编辑前先接管进 Docker，沿用原名称、原端口和原凭据，私钥不离开 VPS；新容器可用后才停用原程序，失败时恢复原程序。
    - 第三方节点按运行它的服务、容器或进程分组处理；删除只停用，不删除任何文件。
    - 被接管或停用的节点都可以还原。
    - VPS 上删除或停用的节点，路由器上导入的同名节点一并删除（仍在落地池中的保留并提示）。
  - **防火墙**：自动放行、关闭，只增删自己加的规则（带 `homenet:` 标记），不碰 SSH 和其他规则；云厂商安全组会提示需要放行的端口。
  - **内核升级**：Docker 节点逐个用本版本固定的镜像重建并检查端口，失败的节点退回原镜像。
  - **依赖**：缺少 python3、iproute2、openssl、Docker 时，在 Debian / Ubuntu 上自动安装；其他系统列出缺少什么，不做任何改动（结果 `missing_dependency:<名称>`）。
  - **Reality 伪装目标检查**：新建或修改 Reality 节点后，检查伪装目标是否由常见 CDN 提供，是的话提示更换（只提示）。
  - **节点状态**：VPS 上报全部节点的来源、状态、可用操作、分组和表单（不含凭据），日常的只读拉取同时读取，经 `nezha_status` 提供。
- **自有域名证书**：Docker 节点直接读取 `/etc/homenet-xray/tls/` 里的证书；`acme-renew.sh` 续期后重启用这张证书的容器。
- **识别已有节点**：额外在 VPS 本机记录每个节点由哪个服务、容器或进程运行（不含凭据），供接管和停用使用；跳过 HomeNet 自己的 Docker 节点。识别脚本缺少依赖时列出缺失项并退出，不做任何改动。

### homenet-web

- 「维护与同步」每台 VPS 只有一个节点列表：显示来源（Docker / 宿主机 / 第三方）、状态、端口、是否共享、内核版本和是否已导入，并按 VPS 上报提供编辑、删除、接管、还原、导入；不能做的操作置灰并说明原因。
- 「新建节点」先选部署方式和协议，字段由 VPS 上报。
- 对第三方节点操作前，提示这不是 HomeNet 部署的节点，并列出同组受影响的全部节点。
- 路由器没有 `vps_nodes` 能力时，仍显示原来的部署、清理按钮和识别列表。

### 其他

- 程序体积预警线调整为 5,456,056 字节（硬上限不变）；网页源码检查目标调整为 400 KiB（安装后体积上限仍为 320 KiB）。
- 尚未实机验证：firewalld / nftables / iptables、在全新 VPS 上自动安装 Docker、arm64 VPS、由 systemd 服务或普通进程运行的第三方节点的停用与还原。
## 2.2.0（2026-12-06）

包版本：`homenet` 2.2.0-1，`homenet-web` 2.2.0-1，`luci-app-homenet` 2.2.0-1（依赖仍为 `homenet (>= 2.1.0)`）。升级不重启代理插件与 dnsmasq。

### homenet

- **识别 VPS 上已有的节点**（新增管理任务 `task_start_vps_discover {vps_id, region, deploy_pat}`）：用一次性部署令牌把只读识别脚本 `discover-nodes.sh` 下发到白名单内的 VPS，找出正在运行的 Xray / v2ray / sing-box 节点（第三方脚本、手工部署和 Docker 容器里的都算）。
  - 支持：Xray 的 VLESS-Reality、VLESS + TLS（WS / XHTTP）、VMess、Hysteria2；sing-box 的 AnyTLS、Hysteria2、VLESS-Reality、VLESS + TLS（WS）。其他的列出跳过原因。
  - 只导出客户端连接信息：Reality 公钥在 VPS 本机由私钥换算，私钥、证书、密钥文件不会离开 VPS；自签证书改为固定指纹。除了导出文件，VPS 上的服务、容器和防火墙一律不改。
  - 结果经过和一键部署导出相同的校验后缓存在路由器上；识别本身不导入、不生效。
- `nezha_import` 新增参数 `source: "discovered"`，用来导入识别到的节点（与原有导入相同的写入顺序和回滚）；`nezha_status` 列出识别到的节点（名称、协议、端口、是否已导入，不含任何凭据）。命令行新增 `homenet vps discover` 与 `homenet nezha import --source discovered`。新增能力标志 `vps_discover`，接口总数 30 → 31。
- **Reality 节点适配新版 Xray 服务端**：Xray 26.9.8 起，Reality 服务端要求客户端携带 X25519MLKEM768 密钥交换。自建 Reality 节点现在默认带上（`support-x25519mlkem768`），一键部署安装的 Xray 和这类新服务端恢复可用。节点凭据新增可选字段 `mlkem`（`on` / `off`，缺省为开启），只有很老的 Xray 1.8 服务端需要关闭；识别脚本遇到这类服务端会自动写成关闭。开启时需要代理内核 1.19.9 及以上。
- **alpha / Smart 内核不再误拒节点**：这类内核没有标准版本号，原来需要较新内核的自建节点（AnyTLS、XHTTP、CA 指纹、ML-KEM）会被直接拒绝。现在改为对每项功能做一次只在内存里的配置预检，全部通过才放行；读得出版本号的内核仍按版本判断。

### homenet-web

- 「维护与同步」每台 VPS 新增「识别已有节点」（选择地区并输入一次性令牌），识别后列出节点，勾选后导入。
- 「录入节点凭据」对 Reality 节点提供 ML-KEM 开关。

### 其他

- 安装脚本 `scripts/install-openwrt.sh` 新增 `--no-luci` 参数，README 里的备用下载地址改用国内可直连的 `fastly.jsdelivr.net`；GitHub Actions 组件升级到 v7，Playwright 升到 1.65.2。
## 2.1.3（2026-12-06）

包版本：`homenet` 2.1.3-1，`homenet-web` 2.1.3-1，`luci-app-homenet` 2.1.3-1（依赖仍为 `homenet (>= 2.1.0)`）。升级不重启代理插件与 dnsmasq。

### homenet

- 新增只读方法 `sub_status`：经代理内核控制器读取每个上游订阅的节点数、在线数、上次更新时间，以及订阅方提供时的已用 / 总流量与到期时间；只返回数字与时间，不含节点名、地址或订阅链接。控制器不可读时明确返回「不可用」。
- 新增诊断任务 `task_start_sub_update {sub}`：经控制器立即重新拉取一个订阅，内核自行下载并原地替换节点，不重启（核对内核进程号）；只尝试一次，失败时保留现有节点；未知或非法的订阅标识不会发往控制器。新增能力标志 `sub_update`，接口总数 28 → 30。

### homenet-web

- 「上游订阅」每一行显示节点（在线）数、更新时间、已用 / 总流量与到期日期，并在 7 天内到期、已过期、剩余流量不足 10%、没有节点时给出提醒；新增「立即更新」按钮，进度显示在顶部任务栏，任务进行中按钮锁定。
- 点「检查并生效」确认后，到生效完成之前，底部栏锁定（显示「正在生效，请等待完成…」），不能再次点「检查并生效」或「放弃修改」。
## 2.1.2（2026-12-06）

包版本：`homenet` 2.1.2-1，`homenet-web` 2.1.2-1，`luci-app-homenet` 2.1.2-1（依赖仍为 `homenet (>= 2.1.0)`）。路由器侧程序与 2.1.1 行为相同，升级不重启代理插件与 dnsmasq。

### homenet-web

- 控制台脚本按页面拆分：`app.js` 保留公共部分、路由与启动，另有 `page-overview.js`、`page-routes.js`、`page-inbound.js`、`page-maintenance.js` 四个页面文件；启动时全部加载，界面与行为不变。拆分不减小总体积；安装后网页文件的上限由 280 KB 提高到 320 KB，为后续功能留出空间。
- 独立服务（homenet-serve）同时提供新增的页面文件。

### 发布

- 新增可复现的自动发布流程：推送版本标签后，GitHub 在固定版本的构建环境中离线构建两次，两次结果必须逐字节一致，然后生成**草稿**发布（由维护者核对后手动发布，不会自动公开）；也可手动对任意已发布版本重建并与已发布文件逐字节比对。
## 2.1.1（2026-12-06）

包版本：`homenet` 2.1.1-1，`homenet-web` 2.1.1-1，`luci-app-homenet` 2.1.1-1（依赖仍为 `homenet (>= 2.1.0)`）。

### homenet

- 内置规则集改从 jsDelivr 镜像下载（`fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta`，与原 GitHub 地址逐字节相同）。国内网络通常无法直连 GitHub raw 地址，所有代理节点失效时，下载回退组切到直连也拉不到规则集；镜像可以直连。规则集地址的变化只涉及受管部分，生效为热重载。

### homenet-web

- 「自建节点与落地池」改为按用途列出：日常默认、成本优化、AI 专用、高质量 IP 各一行，显示使用的落地池和失效时的处理，点「编辑」修改。AI 专用和高质量 IP 可多选落地池，并可分别选择全部失效时「直接拒绝」或「改走代理出口」；落地池列表显示每个池被哪些用途使用，被使用的池不能删除。告警 `sensitive_ai_relaxed` / `sensitive_hq_ip_relaxed` 改为易懂的说明。
- 打包时对 JS 逐行压缩（去掉行内注释与不影响语义的空白，字符串与正则原样保留，换行不变），安装后的网页文件约减少 19 KB，为后续功能留出空间；测试逐个文件验证压缩前后的词法记号与换行完全一致。
## 2.1.0（2026-12-06）

包版本：`homenet` 2.1.0-1，`homenet-web` 2.1.0-1，`luci-app-homenet` 2.1.0-1（前端依赖 `homenet (>= 2.1.0)`）。

### homenet

- 自定义规则集链接：公开链接直接保存在意图（`rule_sets[].url`），含令牌、密钥或订阅路径的私密链接仍保存在凭据库（`url_ref`），二者必居其一；规则集上限 32 → 64。接管时公开规则集不再写入凭据库。
- 自定义规则新增 `disabled`（保留在列表中但不生效）与 `late`（排在局域网与国内直连规则之后，即广告拦截所在位置，适合大型拒绝列表）。
- 进程名规则在「按进程匹配」关闭时不再被拒绝，改为编译告警 `process_mode_off`。
- `homenet tidy [--json] [--apply]`（仅命令行）：预览或执行规则整理——公开规则集链接移出凭据库、删除与内置规则集重复的社区规则集、拒绝类规则集移到国内直连之后、删除被后续规则完整覆盖且去向相同的单条规则（依据内核自身的 GeoSite.dat、内置规则集与已缓存的规则集文件判断；通配、正则与会解析域名的 IP 规则按保守方式处理）。整理只改动受管的规则部分，生效为热重载。
- 下载回退：新增策略组 `⬇️ 下载回退`（fallback [Proxies, DIRECT]）与第 2 条规则 `IN-TYPE,INNER,⬇️ 下载回退`：内核自身发起的下载（规则集、GeoIP / GeoSite、LightGBM 模型）在代理可用时走代理，全部失效时直连。修复冷启动时节点不可用导致规则集全部为空的问题（本地虚拟机实测：缓存清空 + 节点全部失效，修复前 17 个规则集全部为空，修复后约 25 秒全部加载）。
- 中转节点新增 `via: {region}`：经各订阅同一地区的故障切换组（`<地区>-主备`）中转；只有一个订阅时为该订阅的地区组。
- `status.homenet_version`：已安装的 homenet 版本。

### homenet-web

- 新增「自定义规则集」卡片：添加、编辑、删除、批量导入（每行 `链接,去向[,标识]`），自动判断内容类型与私密链接；规则集按去向加入统一的规则顺序。
- 自定义规则长列表：搜索、按去向筛选，超过 12 条默认折叠；可标记「暂时停用」与「排在国内直连之后」；去向增加直连优先、国内、AI 专用、高质量 IP、流媒体等业务组。
- 中转默认「自动 · 标准前置」（多订阅故障切换），可选「自动 · 低成本前置」、自动 + 地区（跨订阅地区主备）或固定单个订阅。
- 「运行状态」卡片显示 HomeNet 版本；底部「技术详情」改为易懂的版本、内核、连接方式、接口匹配与地理数据更新时间。
- 新建配置的订阅名称不再预填中文；生效与接管提示的中断时间改为约 10–40 秒；概览流量走向在宽屏英文下不再错位换行。

### luci-app-homenet

- LuCI 1 状态卡片显示 HomeNet 版本。
## 2.0.0（2026-12-05）

包版本：`homenet` 2.0.0-1，`homenet-web` 2.0.0-1，`luci-app-homenet` 2.0.0-1（三个包一起升级；两个前端依赖 `homenet (>= 2.0.0)`）。v1.0–v1.6 是内部开发里程碑，2.0.0 是第一个正式基线，不再保留早期开发版本的兼容层。

### homenet

- 移除 v3 模板运行时：v3 渲染 / 暂存 / 严格凭据读取 / Gist 规则源、`init` / `export` / `pull-vps` / `intent import-v3` 命令全部移除。没有 `/etc/homenet/intent.json` 的路由器为「未接管」：`sync` / `apply` 直接拒绝（退出码 1），不写任何文件。快照改为保存 UCI `openclash` 与生效的 `HomeNet-v4.yaml`，旧快照仍可恢复。
- 接管适配普通 OpenClash 配置：插件默认的 `router_self_proxy`（1）与 `enable_redirect_dns`（1）不再是阻断项——前者保持不变并作为需确认项，后者是受管键（接管时设为 2）；IPv6 跟随路由器当前设置；ACL4SSR / PROXY / Auto / Fallback 等社区策略组按含义映射（默认成员为 DIRECT / REJECT 的选择组、名称含 直连 / 拦截 / Netflix / YouTube / 流媒体 / AI 等）；局域网与中国直连规则视为内置；节点已展开、没有订阅提供者的配置会使用插件中同名的订阅设置，找不到时给出明确的阻断原因。
- 体检合并：`homenet doctor` 新增「网络」（默认路由、接口 MTU、TCP 443 连通性，`--offline` 跳过）、「安全」（配置目录与 TLS 私钥权限、SSH 密码登录）与「数据更新」三部分；独立的 `diag` / `audit` 命令移除。
- 快照管理原生化：`homenet backup list | verify <快照> | prune [--keep N]` 由 Go 实现（输出与保护规则不变）。路由器上不再运行任何 shell 脚本，`homenet` 包不再依赖 bash。
- 契约 3：`contract` 与 `contract_max` 均为 3；每个 ubus 回复与 CLI JSON 都带 `envelope`；失败只给 `code` / `detail_code`（不再有 `error` / `detail` / `reason` 文本）；状态值为 ASCII 码（`running` / `stopped` / `loaded` …）。v3 的 `audit` 方法移除；新增诊断组方法 `task_start_data_refresh`（方法数 28）。
- 地理数据与模型更新：经运行中内核的控制器更新 GeoIP / GeoSite（`POST /configs/geo`），Smart 内核且开启 `general.smart_lightgbm` 时同时更新 LightGBM 模型（`POST /upgrade/lgbm`）；内核进程不变、不重启代理插件；没有可用出口时记录原因并保留现有文件，不反复重试。`homenet refresh` 立即执行；`homenet cron install | remove | status` 管理每周任务（默认安装，周日 03:00–05:59 之间、每台路由器固定的时间；显式移除后升级也不会重新安装）。
- 新意图字段 `general.smart_lightgbm`（可选，默认关闭；与 `smart_core: "off"` 冲突）：只在检测到 Smart 内核时为自动选择组写入 `uselightgbm: true`；切换属于热重载。
- 体积：amd64 5,275,832 B（v1.6.0 为 5,746,872 B），arm64 4,980,920 B；硬上限降为 5.25 MiB，告警线 5,324,984 B。

### homenet-web

- 未接管的路由器打开控制台时显示欢迎页，提供「接管现有配置」（预览 → 逐项确认 → 接管）与「新建配置」（填入订阅链接 → 检查并生效）两个入口，任何页面都不会停在空白状态。
- 只接受契约 3 回复：缺少有效 `envelope` 的回复按格式错误处理，不再读取旧字段。
- 「维护与同步」新增「地理数据与模型更新」卡片（上次结果、失败原因、每周任务状态、立即更新）；常规设置新增「Smart 组使用 LightGBM 模型」开关。

### luci-app-homenet

- LuCI 1 状态卡片读取 ASCII 状态码；后端版本不匹配时提示一起升级三个软件包，不再读取旧格式数据。LuCI 2 内嵌控制台随 homenet-web 更新。

### 已知问题

- 接管时需要重启代理插件与 dnsmasq 一次（约 2–3 秒解析中断）；之后只改订阅、节点、策略组、规则或 LightGBM 开关时走热重载。
- 接管会停用插件的自定义 DNS 服务器与覆写脚本（备份后），并且不迁移入站监听器；需要时在本工具中重新创建。
## 1.6.0（2026-12-05）

包版本：`homenet` 1.0.0-35，`homenet-web` 1.0.0-8，`luci-app-homenet` 1.0.0-24。

### homenet

- 接管预览（v1.6.0 C）：新增只读命令 `homenet adopt inspect|preview` 与 ubus 方法 `adopt_preview`（read 组；方法数 25 → 26），读取路由器上正在使用的 OpenClash 配置，给出迁移到 v4 意图的逐项报告：上游订阅、规则集、规则、策略组、外部回连入口、关键开关（`router_self_proxy` 必须为 0、`enable_redirect_dns` 必须为 2）、自定义覆写脚本与自定义 DNS、受管 UCI 键的变化，以及每一个无法原样迁移的项目（阻断项 / 需确认项）。报告不含任何链接、域名、IP、凭据或文件内容：来源只显示哈希前缀，规则内容只显示类别。预览不写任何文件。
- 冷启动修复（v1.6.0，接管实测发现）：v4 订阅一律直连下载（`proxy: DIRECT`，检查项 `provider_direct`）。此前订阅下载按规则走 `MATCH` → `Proxies`；当自建落地池排在 Proxies 之首而订阅节点尚未下载时，下载会经过一个以空订阅组为前置的中转节点，首启得到 0 个节点并触发回滚。接管时另把每个已迁移订阅原有的节点缓存复制为 v4 缓存（保留时间戳，不覆盖有效缓存，只读写代理插件目录内的文件），首次启动即可直接使用。
- 接管保留自建节点（v1.6.0 V）：凭据库新增 `vmess` 节点类型（仅 AEAD；传输 tcp / http / ws，可选 TLS，不允许跳过证书校验）。接管时，经前置拨号（`dialer-proxy`）的自建节点订阅不再是阻断项：从路由器上的节点缓存按订阅自己的筛选条件取出节点（同一节点只存一份），写入凭据库并生成中转自建节点与落地池；AI / 高质量 IP 分流、默认落地与低成本落地都固定到这些自建落地，并保持原配置的优先顺序；报告中仍只显示哈希与类别。缓存缺失或节点形态不受支持时仍为阻断项。
- 控制台接管入口（v1.6.0 G）：「维护与同步」新增「接管现有配置」卡片（路由器尚未由本工具管理、且后端声明 `adopt` 能力时显示）。预览以表格列出关键开关、上游订阅、规则集、规则、策略组与受管开关的变化，来源只显示哈希前缀；每个需确认项都要单独勾选，并确认维护窗口，才能开始接管；有阻断项时无法开始。生效确认页新增维护窗口勾选（需要重启时才会用到），并说明只改订阅、节点、策略组或规则时会尝试不重启直接重新加载。中英文、独立控制台与路由器管理界面内嵌均已覆盖。
- 热重载（v1.6.0 H）：v4 模式下，如果新代际与已生效代际只在订阅、节点、策略组、规则集与规则（以及 DNS 分流策略 / fake-ip 过滤）上不同，且受管 UCI 键不变，生效时改为经代理内核控制器重新加载（`PUT /configs?force=true`），不停止、不启动 OpenClash，因此不会重启 dnsmasq、不会中断全屋 DNS。重新加载只替换正在运行配置中由本工具管理的部分，OpenClash 写入的端口、密钥、DNS 监听、TUN 等保持原样；生效后要求内核进程不变、控制器响应、规则集数量与偏离检查一致。失败时经控制器恢复上一份配置；恢复也失败则报告 `RESTORE_FAILED`（原因 `hot_reload_revert_failed`），绝不自动重启。其余改动仍走原有的重启式生效；接管后的路由器上，重启式生效需要显式确认维护窗口（`homenet apply --window` / `task_start_apply` 参数 `confirm_window`，否则原因 `maintenance_window_required`）。设置 `HOMENET_HOT_RELOAD=0` 可强制重启式生效。
- 接管执行与恢复（v1.6.0 D）：`homenet adopt apply --confirm <预览确认码>` / `adopt restore` 与 ubus 任务 `task_start_adopt` / `task_start_adopt_restore`（admin 组；方法数 26 → 28）。确认码必须与当前预览一致、预览中没有阻断项、尚无 v4 意图，才会开始；开始前完整备份 openclash / dhcp 的 UCI、正在使用的配置文件和自定义覆写脚本；随后写入 v4 意图、停用自定义覆写脚本与自定义 DNS（同一次 UCI 提交），再走正常的预检与生效事务。任何一步失败都会撤销接管自己的写入，路由器回到原配置。生效后重新读取 `router_self_proxy`、`enable_redirect_dns` 与 dnsmasq 上游设置，任何变化都按失败处理。不修改网络、防火墙、无线与 DHCP 选项。恢复（`adopt restore`）写回原配置后同样要求代理插件稳定运行，否则报告 `RESTORE_FAILED`（原因 `restore_unhealthy`）。
- 自定义规则集（v1.6.0 C）：意图新增 `rule_sets`（远程规则集，链接保存在凭据库中），自定义规则新增 `RULE-SET` 类型，以及「直连优先 / 中国 / AI / 高质量 IP / 海外流媒体 / Netflix / YouTube」去向。未使用时现有意图逐字节不变。
### homenet-web

- 概览流量走向（v1.6.0，接管实测发现）：按前置角色中转的自建落地池（接管生成的形态）在链路中显示「标准前置 / 低成本前置」，不再显示一个空白环节。

### 已知问题

- 接管后代理插件的地理数据与 Smart 模型自动更新开关为关闭（由本工具统一管理），需要时在插件中手动更新；不重启插件的更新方式计划在后续版本提供。
- 接管时需要重启代理插件与 dnsmasq 一次（约 2–3 秒解析中断）；之后只改订阅、节点、策略组或规则时走热重载，不再重启。
- 接管会停用插件的自定义 DNS 服务器与覆写脚本（备份后），并且不迁移入站监听器；需要时在本工具中重新创建。
## 1.5.0（2026-12-05）

包版本：`homenet` 1.0.0-34，`homenet-web` 1.0.0-7，`luci-app-homenet` 1.0.0-23。

### homenet

- 恢复后健康核验（v1.5.0 A）：应用失败自动恢复与手动回滚后，不再以一次 `pgrep` 判定成功。改为在约 45–75 秒内确认：代理插件仍为启用状态（重新读取）、procd 服务实例在运行、恰好一个代理内核进程且在 5 秒间隔前后身份（PID 与启动时间）不变、加载的是预期配置文件、控制器 `/version` 返回 200（配置了 `secret` 时携带 Bearer 头，未配置时不带）。任一不满足即以退出码 3（`RESTORE_FAILED` / `recovery_failed`）结束，任务结果 `reason` 与信封 `detail_code` 给出原因码：`proxy_disabled_after_restore`、`proxy_service_not_running`、`core_not_running`、`core_ambiguous`、`core_config_mismatch`、`core_unstable`、`controller_unreachable`。本工具不会自动重新启用代理插件。实机发现：恢复后插件因内核启动失败自行停用，旧检查却已报告恢复成功。
- 内核能力探测（v1.5.0 A，Tier 0）：Smart / alpha 内核没有版本号时，对外部回连入口用到的 trojan / AnyTLS 协议，用内存中的最小配置对已安装内核做一次 `-t` 解析；解析通过即视为支持，不再仅因无法比较版本而拒绝。可用内存低于 48 MiB 时不探测（仍按原规则拒绝）。出站协议的版本要求不变。
- 统一 Smart 开关（v1.5.0 A，Tier 1）：意图新增可选 `general.smart_core`（`on` / `off`，不设置则保持路由器现有插件设置，已有意图逐字节不变）。应用时与 25 项受管设置在同一次提交中同时设置 `smart_enable`、`auto_smart_switch`、`core_type`。预检新增阻断项 `smart_core_mismatch`：启用 Smart 但已安装内核不是 Smart 版本时拒绝（插件启动时会尝试下载 Smart 内核，失败即停用自身）。本工具从不下载或更换内核文件。`capabilities.smart_toggle` = true。

### luci-app-homenet（v1.5.0 L）

- LuCI 2：菜单「服务 → HomeNet」直接显示完整控制台，外观与独立控制台相同；使用当前 LuCI 登录会话，不再跳转到 8090 端口、不需要第二次登录。路由器网页服务器拒绝在框架中显示 .html 文件时（如 GL.iNet 的 nginx）也能正常内嵌（实机发现并修复）。插件安装一个指向 homenet-web 文件的链接（不复制文件）；未安装 homenet-web 时显示安装提示。原状态卡片与审计页（其内容已在控制台中）移除。
- LuCI 1：只保留一张使用控制台视觉语言的卡片：状态摘要、独立控制台开关与端口、「打开 HomeNet 控制台」按钮；保存走 LuCI CSRF 令牌，并在当前会话 ACL 允许后才调用后端。原审计页移除。
### homenet-web

- 自定义规则与检查说明（v1.5.0 F）：「线路与分流」新增自定义规则编辑器（添加 / 编辑 / 删除 / 上下移动；按顺序匹配，位于内置分流规则之前；按类型校验域名、网段、端口、分类与进程名，IP 类规则可选不解析域名；进程名规则需先开启按进程匹配）。所有编译与审计检查项（含实时校验与意图字段错误）在预检结果与审计明细中都有中英文说明，不再只显示代码。
- 编辑器（v1.5.0 E）：「线路与分流」可添加 / 编辑 / 删除落地池（成员节点、选择策略、显示名称；正在用作默认或成本优化落地的池不能删除）；可编辑自建节点（地区、直连或经中转、中转上游与可选中转地区、显示名称）；可编辑上游订阅（显示名称、角色，并可只写更换订阅链接）。未改动的部分保存时逐字节保持原样。
- 控制台入口（v1.5.0 L）：「维护与同步」新增「控制台入口」卡片，可开关独立控制台并修改端口（1024–65535，拒绝 80、443、9090、代理内核端口与外部回连端口）；只修改与重启独立控制台自己的服务。后端新增 `web_config` / `web_config_set`（方法数 23 → 25，`capabilities.web_config`）。
- 发布体积（v1.5.0 B）：打包时去除 `www/` 中 JS / CSS 的注释与空白（仅删除整行注释块、整行 `//` 注释与空行，代码行原样保留；遇到可能误删的写法直接拒绝构建），256 KiB 上限改为按实际安装字节计算；git 中的源码保持可读。当前安装体积约 201 KiB（源码约 236 KiB）。
- 常规设置新增「Smart 内核模式」（保持插件当前设置 / 开启 / 关闭，仅在后端声明 `smart_toggle` 时显示）；`smart_core_mismatch` 与上述恢复原因码均有中英文说明；应用后恢复失败时弹窗给出原因，而不是只显示结果码。
### 已知问题

- 只有官方 Mihomo 正式版内核能确定版本号；Smart / alpha 内核上的外部回连入口改由能力探测判断（可用内存低于 48 MiB 时不探测，按原规则拒绝）。
- 在 GL.iNet 固件上，LuCI 由端口 8080 / 8443 上的 uhttpd 提供，80 / 443 是 GL 自己的界面；内嵌控制台请从 LuCI 的「服务 → HomeNet」进入。
- 「控制台入口」中的端口检查以当时代理内核的配置为准；之后修改代理内核端口不会自动迁移控制台端口。

## 1.4.2（2026-12-05）

包版本：`homenet` 1.0.0-33（不变），`homenet-web` 1.0.0-6，`luci-app-homenet` 1.0.0-22（不变）。0 B Go。许可：GPL-3.0-or-later。

### homenet-web

- 「检查并生效」预检失败时，不再只显示「ERROR · ERROR」：从任务日志中读出编译未通过的检查项并给出说明（例如 `inbound_core_version`：外部回连入口使用的协议需要更新的 Mihomo 正式版内核，trojan 入站需 v1.19.3 及以上、AnyTLS 需 v1.19.34 及以上；当前内核为无版本号的 alpha / Smart 构建时同样会被拒绝），并列出同一次预检的警告（如 WAN 端口未放行）。实机发现：测试路由器使用 Smart alpha 内核时，添加 trojan 入口后预检失败但界面没有原因。

### 已知问题与限制

- 同 1.4.1。外部回连的 trojan / AnyTLS 入口需要正式版 Mihomo 内核；Smart / alpha 内核没有可比较的版本号，按设计拒绝（fail-closed）。切换内核时注意：Smart 内核专用的 `smart` 策略组不能被正式版内核解析，需同时关闭 OpenClash 的 Smart 选项。
## 1.4.1（2026-12-05）

包版本：`homenet` 1.0.0-33（程序与内容不变），`homenet-web` 1.0.0-5，`luci-app-homenet` 1.0.0-22（不变）。0 B Go。许可：GPL-3.0-or-later。

### homenet

- 新增 `aarch64_cortex-a53_neon-vfpv4` 架构的 IPK（与 `aarch64_cortex-a53` 为同一个 arm64 程序，只是 IPK 的 Architecture 字段不同）：OpenWrt 23.05 的 IPQ53xx 机型（如部分 GL.iNet 型号）的 opkg 只接受这个架构名，此前无法直接安装。CI、G3 门禁与 README 同步列出四种架构，并有测试保证三处一致。

### homenet-web

- 「凭据」列表：使用中的凭据不再显示一个灰色的「删除」按钮（实机截图中它比可用的删除按钮更像可点击），改为文字「使用中，不可删除」；未使用的凭据仍可删除。
- 「快照与回滚」：时间按「YYYY-MM-DD HH:MM:SS UTC」显示，不再显示后端原样的纳秒与时区偏移（如 `11:25:27.197742078 +0000`）。
### 已知问题与限制

- 同 1.4.0（见下文）。本版的两处控制台修正与新增架构均在测试路由器上实机验证；GL.iNet / OpenWrt 23.05 路由器上的安装验证见发布说明。

## 1.4.0（2026-12-04）

包版本：`homenet` 1.0.0-33，`homenet-web` 1.0.0-4，`luci-app-homenet` 1.0.0-22；另附独立程序 `homenet-serve`（不在 IPK 中）。`contract` 仍为 2，ubus 方法仍为 23 个，路由器上的 `homenet` 程序 amd64 5,583,032 字节（较 1.3.0 增加 12,288）、arm64 5,308,600 字节（不变）。许可：GPL-3.0-or-later。

- 自 v1.4.0 起，本文件的每个版本条目按软件包分节（`homenet` / `homenet-web` / `luci-app-homenet`，另有 `contracts/`）；客户端契约的单一来源为 [contracts/](contracts/README.md)。

### homenet

- `vps/deploy-node.sh`、`vps/acme-renew.sh`：带口令保护的私钥（PKCS#8 `ENCRYPTED PRIVATE KEY` 或传统 PEM `Proc-Type: 4,ENCRYPTED`）在任何改动之前即被拒绝，并给出明确提示；配对检查调用 `openssl pkey` 时使用空口令（`-passin pass:`）并从 `/dev/null` 读入，不会等待口令输入。xray 无法加载这类私钥，请改用未加密的私钥。
- `vps/deploy-node.sh`：`vless-ws-tls` 重启后的 TLS 握手检查失败时，提示中写明该单元仍在运行、使用的是操作者提供的证书与私钥（未改动、未记录），修正后重新部署即可。
- `vps/deploy-node.sh --uninstall` 也会删除路由器上传留下的暂存文件 `deploy-node.sh.new` / `acme-renew.sh.new`（`--remove vless-ws-tls` 会删除 `acme-renew.sh.new`），状态目录因此能被完整删除。
- 路由器下发到 VPS 的固定命令改为 `exec '<脚本路径>' …`（路径加单引号；路径本身为常量，行为不变）。
- 日志：v3 的 LKG 备份行改为“已备份 N 份有效上游订阅缓存至 LKG 目录: …”。
- 文档：`docs/acme-renew.md` 新增“部署与续期的并发”一节，说明可能重叠的情形、结果与规避方法。
- 代码注释用语统一（不影响行为与任何键名）。
- rpcd：每个带 `ok` 的回复新增顶层 `envelope`（§20 统一结果信封）：`{v, ok, code, detail_code?, path?, data?}`，其中 `code` 为 `ok` 或 `E_*`，`detail_code` / `data.states` 为 ASCII 机器码（如 `task_busy`、`running`、`passive_read_only`）；由同一回复推导，原有键与值全部不变，`contract` 仍为 2。`status` / `intent_get` 的 `capabilities` 新增 `envelope_v3: true`。契约见 `contracts/envelope.schema.json`。

### homenet-web

- `www/qr.js` 文件头注释改为说明其为本项目编写的离线二维码 SVG 编码器（ISO/IEC 18004 字节模式、ECC-L、V1–V14），保留 SPDX 许可标识。功能不变。
- 后端声明 `capabilities.envelope_v3` 且信封有效时，运行状态取自 `envelope.data.states.runtime`，错误附带 `detail_code`；旧后端或信封无效时沿用原字段。界面不变。
- 「线路与分流」新增「常规设置」卡片（v1.4 B1，0 B Go）：可编辑 `general.ipv6`（IPv6 开关）、`geodata_loader`、`find_process_mode`、`health_interval_s`（60–3600 秒）与 `rule_profile`；选项来自后端 `intent_get` 的 `enums`。只写入与当前生效值不同的键，未改动的键与其它配置段原样保留；修改进入草稿，经「检查并生效」应用。
- 「外部回连」补齐配置（v1.4 B2，0 B Go）：可编辑允许访问的内网段 `lan_allow`（CIDR，最多 16 个），并可添加、编辑、删除入口（`id` / 模式 / 协议 / 监听地址 / 端口 / 分流模式，最多 4 个；VLESS-Reality 另有伪装目标与 SNI）。证书与私钥、公网主机名与端口经 `secret_set` 只写保存；新入口或更换协议时经 `inbound_rotate` 生成凭据，一次性返回的客户端信息不保留、不显示，客户端配置请用「导出 / 扫码」获取。保留端口、端口冲突、公网直连协议与证书缺失在表单中提前提示，后端校验为准。
- 「维护与同步」新增「节点面板设置」（v1.4 B3，0 B Go）：可启用或停用节点面板同步、填写面板地址与只读令牌（经 `secret_set` 只写保存，留空表示沿用已保存的值，不回显）、编辑服务器 ID 白名单（最多 16 个）；允许调用的只读工具只读显示。数据来源为 `intent_get` 与 `secret_list`。
- 中英双语界面（v1.4 B5，0 B Go）：顶栏新增「界面语言」选择（中文 / English），默认按浏览器语言，不写入任何存储；英文模式下按词典替换界面文字，用户输入的名称、主机名、ID 与技术字段（协议名、键名、CIDR、版本号、单位）保持原样。新增 `www/lang.js`（替换引擎）与 `www/lang-en.js`（英文词典）；测试保证词典与源码中的中文界面文字一一对应，新增未翻译的中文文字会使构建失败。
- 页面启动时探测 `api/v1/health`：由 `homenet-serve` 提供时改用访问令牌登录与 REST / SSE（令牌只在页面内存中）；由 uhttpd 提供时照旧使用 `/ubus`（v1.4 B4）。
- 「维护与同步」新增「凭据」列表：只显示引用名、类型、使用状态、主机名掩码与指纹前缀；未被已保存配置引用的凭据可在输入引用名确认后经 `secret_delete` 删除，使用中的凭据不可删除。

### homenet-serve（新增，可选，不在 IPK 中）

- Route B 独立服务程序（v1.4 B4）：直接提供控制台页面，并把调用转给 `homenet __rpcd call <方法>`；REST `POST /api/v1/call/<方法>`（只接受契约中的 23 个方法）、任务进度 SSE `GET /api/v1/tasks/<id>/events`、`GET /api/v1/health`。单个内存 Bearer 令牌（每次启动随机生成，只在标准错误输出一次，常量时间比较，不记录），默认只监听 `127.0.0.1:8091`，绑定其它地址需 `--allow-remote`。不含多用户、TLS 与数据库。路由器上的 `homenet` 程序不含任何 HTTP 代码（架构测试保证其依赖闭包不包含 `internal/serve`）。见 [docs/homenet-web.md](docs/homenet-web.md)。

### luci-app-homenet

- 状态卡片：当前账号无权读取 `homenet_web` 配置时，显示“当前账号无权读取 homenet_web 配置（需要 luci-app-homenet 读权限），无法显示控制台入口。”，不再误显示安装提示；运行状态与审计行照常显示。LuCI 2 页面按 `uci get` 的返回区分：无权限（ubus 状态 6，或 JSON-RPC -32002）显示上述提示，配置不存在（ubus 状态 4）仍显示安装提示；LuCI 1 页面先以当前登录会话检查 `homenet_web` 的读权限，无权限时显示同一提示。

### 已知问题与限制

- **实机验证覆盖**：v1.4.0 在测试路由器（OpenWrt 21.02 兼容衍生版，LuCI 1 / fw3，aarch64）上升级到本版三个 IPK 后做了只读验证：统一结果信封（状态码、错误码与 `detail_code`）、`capabilities.envelope_v3`、真实 `session.login` 密码登录经 LAN 上的 `homenet-web`、四个页面与新表单在 1440 / 390 宽度下的显示与中英切换（未保存任何修改）、`task_start_probe` 的 `groups` 以 JSON 数组经 ubus 到达并被校验，以及 `homenet-serve` 在路由器回环地址上的令牌认证、方法白名单、SSE 参数校验与退出清理。新表单的保存路径（`intent_set` / `secret_set` / `inbound_rotate` / `secret_delete`）由单元测试与浏览器端到端测试覆盖，未在实机上写入；本版没有对测试 VPS 做实机操作。
- 路由器 → Nezha 面板 → VPS 的端到端路径与真实 CA 的 ACME 申请仍只由单元测试与 VPS 侧脚本验证（同 1.3.0）。
- `acme-renew.sh`：对未到期证书执行 `renew --force` 后若回滚，之后的定时续期判为未到期而不会自愈，见 [docs/acme-renew.md](docs/acme-renew.md)。
- 1.3.0「已知问题」中计划在 1.3.1 修复的各项（加密私钥直接拒绝、部署失败提示、`--uninstall` 清理暂存文件、命令模板路径加引号、控制台载荷断言、归因与并发说明、LuCI 无权读取提示、残余用语）已在本版修复（见上文 homenet / luci-app-homenet 各节）；`.local` SNI 沿用、第 0 条 QUIC 拒绝规则，以及 1.1.0 的 HY2-F2、UDP 端口需手动放行与沿用 1.0.0 的主题问题仍然有效。
- `homenet-serve` 是可选的独立程序：只提供单个访问令牌，没有多用户、权限分级、TLS 与数据库；默认只监听回环地址，需要远程访问时请经 SSH 隧道。
- 中英双语：英文由词典逐段替换，部分由多个片段拼成的句子用词较直；用户输入的名称不翻译。
## 1.3.0（2026-12-04）

包版本：`homenet` 1.0.0-31，`luci-app-homenet` 1.0.0-21（rpcd ACL 的 admin 组新增 `task_start_acme_renew`；精简为状态卡片与控制台入口），新增 `homenet-web` 1.0.0-2。许可：GPL-3.0-or-later。

### 新增

- Contract v3 基础（v1.3 B1，只做增量）：`status` 与 `intent_get` 新增 `contract_max: 3` 与结构化的 `capabilities` 功能表：`vps_protocols`（B1 时为 `["hysteria2","vless-reality"]`）、`vps_cleanup`、`probe_scope`、`network_preset`（均为 `true`）、`acme`、`ca_fingerprint`（B1 时均为 `false`；1.3.0 中已分别扩展为含 `vless-ws-tls` / `true`，见下文）。`status.capabilities` 只含这几个键；`intent_get.capabilities` 原有的协议表、`features` 与 `limits` 保持不变，只增加这几个键。
  - **兼容性决定**：`contract` 仍为 `2`。LuCI 1.0.0-16 / 1.0.0-18 以 `contract === 2` 判断是否显示 v2 控件，改为 3 会让它们在新后端上隐藏。新客户端必须通过 `capabilities`（和 `contract_max`）做功能检测，不应再依赖 `contract` 的取值。
  - 新增以 cb2385a（v1.2.0）录制的 v2 兼容金标准：逐一调用 v1 / v2 方法与参数，结果除上述新增键外完全一致；同时固定 `task_status` 的 `result`、`warn_codes`、`attribution` 与清理结果的结构。
- `task_start_probe` 的 `groups` 也可传 JSON 字符串数组（与逗号分隔字符串等价，仍最多 4 个）；存在 v4 代际（已应用或已暂存）时，组名须为其中实际存在的策略组，否则返回 `E_VALIDATION`（路径 `groups`，不回显组名）。没有 v4 代际时仍只做格式检查。
  - 注意：组名按**已暂存或已应用的 v4 代际**校验，而不是路由器当前正在运行的配置。路由器仍在运行 v3 配置、但已经暂存了 v4 代际时，v3 的组名（例如 v3 模板里有而 v4 里没有的组）会被拒绝。
  - ubus 签名中 `groups` 仍声明为 `"string"`（v2 签名类型冻结）。该声明只用于 `ubus -v list` 的展示：rpcd 的 exec 插件把收到的参数原样转成 JSON 交给 `homenet`，libubus 不按签名校验参数类型，因此数组形式经 ubus / rpcd 与命令行都能到达（据 openwrt/rpcd 与 openwrt/ubus 源码，尚未在实机上验证）。
- 第三种 VPS 节点类型 `vless-ws-tls`（`homenet` 1.0.0-26，v1.3 B2）：VLESS + WebSocket 或 XHTTP + TLS，用于套 CDN 或使用自有域名。
  - VPS 脚本：`deploy-node.sh --protocol vless-ws-tls --port <端口> --host <域名> --path </路径> --transport ws|xhttp`。`--host` 与 Hysteria2 自定义 `sni` 规则相同（仅小写、至少两级、不能是 IP、不含敏感词）；`--path` 以 `/` 开头，最长 64 字节，只允许 `[A-Za-z0-9._-]` 与单个 `/`，不允许 `..`。不接受 `--sni` / `--dest`。
  - TLS 证书使用管理员自己的证书与私钥，默认位置 `/etc/homenet-xray/tls/<host>.crt` / `.key`（仅限在 VPS 上手动执行时可用 `--tls-cert` / `--tls-key` 指定其他绝对路径）；缺失、不可读或不是 PEM 时，在改动任何文件之前报错退出。CDN 模式**从不**生成自签证书。脚本中的 `tls_cert_hook` 是 v1.3 B3（VPS 侧 ACME）签发与续期证书的唯一接入点。证书或私钥内容变化时重启单元，节点导出不变。
  - UUID 只在 VPS 上生成一次并保留（`wstls.env`，由 `wstls.ok` 封印）；封印缺失或不一致时整组重新生成并在输出中说明。独立配置 `/etc/homenet-xray/vless-ws-tls.json` 与独立单元 `homenet-xray-wstls.service`，可与另外两种协议并存，互不重启；它与 `vless-reality` 不能使用相同的 TCP 端口（部署前即拒绝，`hysteria2` 走 UDP 不受限）。部署后的监听检查（三种协议都适用）要求监听进程就是该单元的主进程，端口被其他进程占用时部署失败。脚本从不修改防火墙。
  - 导出节点 `{protocol, server, port, uuid, host, path, transport, fingerprint, name, region}`，`server` 为 `--host`（客户端连接的 CDN / 自有域名）。导出 schema 仍为 `homenet.node-export` v1，节点字段按协议增量增加；1.0.0-25 及更早版本的路由器会把含该协议节点的导出整份拒绝（`protocol`），不会误导入。
  - `deploy-node.sh --remove vless-ws-tls` 与 `--uninstall` 会移除该协议的配置、单元、UUID 与导出节点，**不删除**管理员自己的证书和私钥。清理输出新增一行 `export nodes left: <n>`，任务结果的 `export_nodes_left` 据此给出剩余节点数。
  - 路由器：`task_start_vps_deploy` 注册 `vless-ws-tls`，参数闭集为 `vps_id`、`protocol`、`port`、`host`、`path`、`transport`、`node_name`、`region`、`auto_import`、`deploy_pat`（ubus 签名只增加可选的 `host` / `path` / `transport`）；`task_start_vps_cleanup` 接受 `protocol: "vless-ws-tls"`；`capabilities.vps_protocols` 变为 `["hysteria2","vless-reality","vless-ws-tls"]`；`intent_get.enums.node_protocols` 末尾增加 `vless-ws-tls`；凭据库新增该协议的节点字段（封闭集合，不允许 `skip-cert-verify` / `insecure` / `flow`）。`contract` 仍为 `2`，rpcd ACL 不变。命令行 `homenet vps deploy --protocol vless-ws-tls --host … --path … --transport ws|xhttp`。
  - 编译器：生成 Mihomo `type: vless`、`network: ws|xhttp`、`tls: true`、`udp: true`、`servername`（节点 `sni`，未设置时为 `host`）、`client-fingerprint`，以及 `ws-opts: {path, headers: {Host}}` 或 `xhttp-opts: {path, host}`；从不输出 `skip-cert-verify`。键名已对照 MetaCubeX/mihomo v1.19.2 与 v1.19.34 的源码核实。**XHTTP 需要内核 ≥ v1.19.34**：mihomo v1.19.2 至 v1.19.21 没有 `xhttp-opts`（v1.19.22 起才有），与 AnyTLS 一样按 G2 双内核门禁保守取 v1.19.34；内核版本不足时编译拒绝（`outbound_core_version`）。WS 在 v1.19.2 上即可使用。G2 新增 `v4-wstls-base.yaml`（WS，两个内核 `mihomo -t`）与 `v4-wstls-xhttp.yaml`（XHTTP，v1.19.34 `mihomo -t`，v1.19.2 由编译器拒绝）。
  - 审计：`audit_v4` / 生成后复检新增 `tls_bypass`（`fail`，路径 `proxies.<名称>`）：代理带 `skip-cert-verify: true`，或 `ws` / `xhttp` 的 VLESS 代理没有 `tls: true`。
  - 详见 [docs/vless-ws-tls.md](docs/vless-ws-tls.md)。
- 可选的 CA 证书指纹 `ca_sha256`（`homenet` 1.0.0-27，v1.3 B3a）：`vless-ws-tls` 与 `anytls` 节点凭据可写入 64 位小写十六进制（不含冒号）的 `ca_sha256`，与其他凭据一样只写不读。
  - 含义：服务器在 TLS 握手中**实际发送**的某张证书的 DER 编码的 SHA-256，通常取签发服务器证书的中间 CA。编译为 Mihomo 代理的 TLS `fingerprint`（`client-fingerprint` 不变，从不输出 `skip-cert-verify`）。
  - 行为（据 MetaCubeX/mihomo `component/ca` 源码，v1.19.2 / v1.19.19 / v1.19.20 / v1.19.34 核对，未在实机上验证）：指纹与握手证书链中的每张证书逐一比对；命中服务器证书本身时只做指纹比对；命中链中的 CA 证书时，以该证书作为唯一信任根校验服务器证书（有效期、签发关系，v1.19.20 起还校验 SNI 主机名）。服务器不发送的证书（通常是根 CA）不会命中。v1.19.2 只比对指纹、不校验链与主机名，因此**设置了 `ca_sha256` 的节点需要内核 ≥ v1.19.34**，内核版本不足时编译拒绝（`outbound_core_version`）。
  - 仅适用于 `vless-ws-tls` 与 `anytls`：`hysteria2` 的 `fingerprint` 已是必填的服务器证书指纹，`vless-reality` 没有证书链；在这两种节点上写入 `ca_sha256` 返回 `E_VALIDATION`（路径 `fields.ca_sha256`，代码 `unknown_key`）。
  - `capabilities.ca_fingerprint` 改为 `true`，并新增 `capabilities.ca_fingerprint_protocols`（`["anytls","vless-ws-tls"]`，取自凭据库字段表）；界面应只为这些协议提供该字段。`contract` 仍为 `2`，v2 兼容金标准仅多出这一新增键。
  - G2 新增 `v4-capin.yaml`（两个内核 `mihomo -t` 均可解析，v1.19.2 由编译器拒绝）。计算方法见 [docs/ca-fingerprint.md](docs/ca-fingerprint.md)。
- 自有域名证书自动续期 `vps/acme-renew.sh`（`homenet` 1.0.0-28，v1.3 B3c，仅 VPS 侧，Go 无改动）：管理员在 VPS 上运行 `acme-renew.sh issue --host <域名> [--method dns|http] [--dns-provider <插件名>]`，用**自己安装的** ACME 客户端（acme.sh 或 lego；脚本从不下载客户端，找不到时报错且不改任何文件）为 `vless-ws-tls` 签发证书，写入 `deploy-node.sh` 读取的同一路径 `/etc/homenet-xray/tls/<域名>.crt|.key`（原子替换，私钥 0600），并安装 `homenet-acme-renew.timer`（每日、随机延迟、`Persistent=true`）。
  - `renew` 幂等：已安装证书与客户端保存的证书都在 N 天（默认 30）内到期才调用客户端，且从不强制续期（避免触发 CA 重复签发频率限制；仅管理员手动 `renew --force` 才强制）；字节未变不重启。服务单元带 `TimeoutStartSec=30min`。字节变化时重启 `homenet-xray-wstls.service` 并做端口归属检查（`ss -p` pid == `MainPID`），失败则恢复旧证书、再次重启并以非零退出。`status` 只输出非机密信息。
  - 状态文件 `/etc/homenet-xray/acme-state.json`（0600）只含 `host`、`method`、`dns_provider`、`client`、`not_after`、`last_renew`、`last_result`；ACME 账户私钥留在客户端目录，从不导出或打印。与 `deploy-node.sh` 清理模式共用 `cleanup.lock`，二者不会同时进行。脚本从不修改防火墙（HTTP-01 的 80 端口由管理员负责；CDN 后通常须用 DNS-01）。
  - `deploy-node.sh --remove vless-ws-tls` 与 `--uninstall` 现在会停止并删除续期定时器、服务、状态文件与已安装的续期脚本，**保留**证书与私钥；新参数 `--purge-tls`（只能与 `--remove vless-ws-tls` 或 `--uninstall` 同用）连证书一起删除。部署路径与 `tls_cert_hook` 行为不变。
  - 脚本随 IPK 安装到 `/usr/share/homenet/vps/acme-renew.sh`，供管理员复制到 VPS；路由器不执行也不下发它。详见 [docs/acme-renew.md](docs/acme-renew.md)。
- 干净环境初始化脚本 `scripts/bootstrap-openclash.sh`（v1.3 B2）：在刚刷好的 OpenWrt 21.02（fw3）及以上（fw4）上检查并安装 OpenClash 依赖。默认只检查（`--check`），`--apply` 只通过开启签名校验的软件源安装缺失的包，不传 `--force-*`、不删除包、不自行下载；OpenClash IPK 只接受 sha256 与 `--openclash-sha256` 一致的本地文件；安装前后对防火墙、网络、dhcp 与 OpenClash 配置做快照，原有文件有任何变化即报错。检测到 GL.iNet 固件或无法识别设备型号时拒绝（`--force` 可越过），**在一款 GL.iNet 厂商衍生固件机型上无论如何都拒绝**（型号取自 `board_name`、`/proc/device-tree/model` 与 `/etc/board.json` 等多个来源）。不随 IPK 安装。详见 [docs/bootstrap-openclash.md](docs/bootstrap-openclash.md)。
- 路由器触发的证书续期 `task_start_acme_renew`（v1.3 B3b，admin 组，`homenet` 1.0.0-29 / `luci-app-homenet` 1.0.0-19）：参数闭集 `vps_id`（白名单外 `E_NOT_FOUND`）、`host`（可选；须是该 VPS 缓存导出中 `vless-ws-tls` 节点的域名，否则 `E_VALIDATION` 路径 `host`）、`force`（布尔，即 `renew --force`，仅供手动使用）、`deploy_pat`。**没有 `confirm`**：续期不破坏现有配置。任务动作 `vps_renew`（期限 300 秒）上传随 IPK 安装的 `acme-renew.sh`（sha256 校验）并执行固定命令 `acme-renew.sh renew [--host '<域名>'] [--force]`，不拉取、不导入、不应用。结果 `VPS_RENEW_OK` / `VPS_RENEW_FAILED`，`result` 为 `{renewed, not_after, fingerprint_match, fingerprint, last_result}`（`fingerprint` 为证书链第一张 sha256 的前 16 位；`fingerprint_match` 为路由器上该域名节点的 `ca_sha256` 是否都在新证书链中，无此类节点时为 `null`）。`capabilities.acme` 改为 `true`（`contract` 仍为 2，`contract_max` 仍为 3）。`ubus list` 方法数 22 → 23。
  - `acme-renew.sh renew` 结束时多输出一行机器读取的 `renew_result:`（不含机密）；中断的安装（证书与私钥两次替换之间被终止）在下次运行时从 `.prev` 恢复配对的旧证书对。
  - 已知限制：对未到期证书执行 `renew --force` 后若回滚，之后的定时续期判为未到期而不会自愈，见 [docs/acme-renew.md](docs/acme-renew.md)。
- 独立控制台软件包 `homenet-web` 1.0.0-1（v1.3 S2-B，Route A，0 B Go）：专用 uhttpd 实例只监听 LAN IPv4（另可加一个 ULA / 全局 IPv6，链路本地忽略），默认端口 8090，可在 `/etc/config/homenet_web` 修改（1024–65535，且不能是 80 / 443 / 9090）；没有 LAN IPv4 时不启动；从不监听 `0.0.0.0` / `[::]`，不使用 `-a` / `-X`，不修改 `/etc/config/uhttpd` 与防火墙。LAN 接口 `ifup` 时由 hotplug 重启。rpcd ACL 组 `homenet-web` / `homenet-web-diag` / `homenet-web-admin` 的方法划分与 `luci-app-homenet` 相同，另加 `session.access` / `session.destroy`。单页应用按评审意见修正：弱网预设文案改为「探测间隔下限 600 秒 + url-test 容差 100」，v4 默认值单独列出；顶栏只显示运行状态，协议信息移入「技术详情」；v1.3 功能只按 `contract_max >= 3` 与 `capabilities` 显示；登录用户名默认 `root` 且可修改；证书状态由能力、节点导出与最近一次续期任务结果推导；`action_busy` 译为「该 VPS 有其他操作正在进行，请稍后再试」；会话令牌只在内存中，`-32002` 重新登录后只重试一次。模拟传输只在 `tests/homenet-web/` 中，不进入 IPK。`www/` 未压缩约 141 KiB。详见 [docs/homenet-web.md](docs/homenet-web.md)。
- `homenet sync` / `apply`（v4）在有告警时多打印一行 `[homenet] warn_codes: <代码,...>`，只含代码，与 `task_status.warn_codes` 相同；v3 输出不变。

### 变更

- `task_start_vps_deploy` 的参数校验改为按协议分派的封闭表（每个协议有自己的参数集合与校验函数），已有协议的行为与 1.2.0 逐字节一致。B1 时 `vless-ws-tls` 只预留未注册（返回 `E_VALIDATION`，路径 `protocol`）；B2 注册后它有自己的参数闭集，所以带 `sni` / `dest` 的 `vless-ws-tls` 请求改为 `E_INVALID_PARAM`（两者都在启动任务之前拒绝）。
- VPS 动作各自使用独立的锁与结果模型（部署 `vps-deploy.lock`、清理 `vps-cleanup.lock`，以及续期 `vps-renew.lock`，B3b 起由 `task_start_acme_renew` 使用；续期任务只持这把锁，不与部署 / 清理互斥，仍与所有任务共用任务槽锁）。`task_start_*` 的 `E_BUSY` 仍只由任务槽锁决定，与 1.2.0 相同；同一动作已在运行时（例如命令行 `homenet vps deploy` 正在执行），新任务以 `VPS_DEPLOY_FAILED` / `VPS_CLEANUP_FAILED`（原因 `action_busy`）结束且不会访问面板，命令行部署返回 `E_BUSY`。B2 起清理任务还会同时持有部署锁：命令行部署不占任务槽锁，B1 时它与清理任务可以同时作用于同一台 VPS；现在清理任务遇到正在进行的命令行部署会以 `action_busy` 结束。
- v4 编译器直接在一个预分配的缓冲区中生成配置并原样交给暂存，不再整份复制；生成结果逐字节不变。
- 日志与说明文字改用中性用语（如「上游订阅」「OpenWrt 21.02（LuCI 1 / fw3）」）；配置中的组名、意图键名、ubus 参数与 v3 模板保持原样。
- `luci-app-homenet` 精简为状态卡片与控制台入口（1.0.0-20，v1.3 S2-C，0 B Go）：完整控制台（LuCI 菜单「HomeNet 控制台」及 `resources/homenet/` 下的全部脚本与样式）移除，由 `homenet-web` 提供。「运行总览」改为只读状态卡片：运行状态、当前代际、配置模式（v3 / v4）、审计失败 / 告警计数（读取 `status` 与 `audit_v4`；审计不可用时不显示为通过），以及「打开 HomeNet 控制台」按钮，链接为 `http://<浏览器当前访问的路由器地址>:<端口>/`，端口取自 UCI `homenet_web.main.port`（缺省 8090）。未安装 `homenet-web`（或已停用、端口无效）时不显示按钮，改为提示及 opkg 命令，基本状态照常显示。「安全审计与快照」页保留。LuCI 1（Lua）与 LuCI 2（JS）同步修改。rpcd ACL：三组方法不变；read 组新增 `homenet_web` 的 UCI 只读（`uci.get`），只用于读取端口。IPK 约 53.2 KiB → 9.3 KiB。

### 修复

- 1.2.0 已知问题「出口探测限流」：冷却改为按范围（`active` / `all` / `groups`）分别计时，且只在任务被接受后才开始计时；因已有任务运行而返回 `E_BUSY` 的调用不再占用冷却。
- 1.2.0 已知问题「VPS 清理计数」：`--remove <协议>` 后的 `router_nodes_left` 只统计该协议的节点；`--uninstall` 仍统计该 VPS 的全部节点。
- 1.2.0 已知问题「弱网预设」：`weak` 预设对单个上游订阅显式设置的 `health_interval_s` 同样设 600 秒下限；`standard` 的编译结果不变。
- 1.2.0 已知问题「命令行不显示告警码」：见上文 `warn_codes` 一行。
- VPS 脚本上传改为“先暂存、再原子改名”（v1.3 S2-A）：部署、清理与证书续期都先用 `fs.write` 写到同目录的 `<路径>.new` 并核对 sha256，再由固定命令模板 `mv -f '<路径>.new' '<路径>' && exec <路径> …` 改名后执行，续期定时器或前台运行不会读到改写了一半的脚本。sha256 不符时不改名，只删除暂存文件。
- vless-ws-tls 证书与私钥不匹配时不再静默安装（`homenet` 1.0.0-31，PR #52，0 B Go）。实机验证中发现：ACME 客户端交出的证书与私钥不匹配时，`acme-renew.sh` 仍以 0 退出并安装这对证书；Xray 忽略无效的密钥对但照常监听端口，端口归属检查因此通过，TLS 实际不可用，也没有回滚。修复后：`vps/acme-renew.sh` 的 `issue` / `renew` 与 `vps/deploy-node.sh` 的 `tls_cert_hook` 在安装或使用新证书前核对证书公钥与私钥公钥一致，不一致时以非零退出，不写文件、不重启、不改状态，提示中不含密钥内容。重启 `homenet-xray-wstls.service` 后，除端口归属检查外，还用 `timeout 5 openssl s_client` 对 `127.0.0.1:<端口>`（SNI 为配置的域名）做一次 TLS 握手，对端证书须与已安装证书一致（比对 DER 的 sha256，不依赖 CA 信任）；`acme-renew.sh` 握手失败时按原字节恢复上一对证书、重启并再次核对后以非零退出，`deploy-node.sh` 握手失败时以非零退出且不记录新证书。两个脚本都要求 `openssl` 与 `timeout`，缺少时直接报错退出，不跳过检查。修复已在测试 VPS 上复验：不匹配的证书对被拒绝且不改动任何文件，握手失败时恢复上一对证书。
- `luci-app-homenet` 1.0.0-21（v1.3 S2-D，0 B Go）：LuCI 1 状态卡片只在 `audit_v4` 明确返回 `ok: true` 时才显示审计计数（与 LuCI 2 一致），否则显示「审计不可用」；读取 `status` 失败时仍显示「安全审计」一行。
- `homenet-web` 1.0.0-2（v1.3 S2-D，0 B Go）：所有按钮、链接、输入框与下拉框在键盘聚焦时显示 2px 聚焦框（此前输入框与下拉框聚焦时只改变边框颜色）；「经典」主题的次要说明文字对比度由 4.10–4.33:1 提高到 4.5:1 以上。

### 已知问题与限制

- **实机验证覆盖边界**：v1.3.0 在一台测试路由器（OpenWrt 21.02 兼容衍生版，LuCI 1 / fw3）与一台测试 VPS 上做了联合实机验证：`homenet-web` 只监听 LAN（LAN IPv4 与 ULA 的 8090 端口）、保留端口拒绝、没有 LAN IPv4 时不启动、hotplug 重启；LuCI 1 状态卡片与控制台入口；经测试 VPS 上 Hysteria2 节点的 v4 应用；`vless-ws-tls` 部署（TLS 握手与 WebSocket 升级）、证书配对与握手检查、脚本暂存上传与原子改名、VPS 清理；以及回退到 1.2.0 后配置逐字节恢复。以下路径**未在实机上执行**：
  - 密码登录（`session.login`）：只由 CI 与 Playwright 测试覆盖；实机上的控制台端到端测试使用直接创建的 rpcd 会话。
  - 路由器 → Nezha 面板 → VPS 的端到端路径（`task_start_vps_deploy` / `task_start_vps_cleanup` / `task_start_acme_renew`）：VPS 侧脚本已用相同参数直接验证，路由器侧由单元测试覆盖。
  - ACME：只用不联网的模拟客户端验证，没有向真实 CA 申请证书；续期定时器只验证了安装与幂等，未实际触发。
  - CA 证书指纹 `ca_sha256`：已按 [docs/ca-fingerprint.md](docs/ca-fingerprint.md) 的方法在测试证书链上算出并核对，但没有路由器上的客户端实际用它连接。
  - `task_start_probe` 的 `groups` 以 JSON 数组形式经 ubus / rpcd 到达（见上文，依据源码，尚未在实机上验证）。
- **证书配对检查与加密私钥**：私钥带口令加密时，配对检查调用的 `openssl` 可能提示输入口令，而不是直接判为不匹配；请使用不加密的私钥（v1.3.1 改为不提示、直接拒绝）。`deploy-node.sh` 握手检查失败时以非零退出，此时服务仍以管理员提供的证书对运行，但提示中没有说明这一点（v1.3.1 补充）。
- **内存**：在上述测试路由器上（`homenet` 1.0.0-31，每 0.25 秒采样），`homenet` 进程峰值 VmHWM 在 `sync` 时约 7.3 MiB（7,500 kB），`apply` 时约 11.0 MiB（11,304 kB），显式回滚（`task_start_rollback`）时约 9.3 MiB（9,544 kB），均低于 20 MiB 目标，全程无 OOM。`sync` 期间 MemAvailable 最低约 16.6 MiB（17,044 kB），出现在内核静态预检（`mihomo -t`，当时有两个内核进程）期间；该窗口之外最低约 32.6 MiB（33,348 kB），因此这次低谷来自内核进程，而不是 `homenet`，与对 1.2.0 中约 11.3 MiB 低谷的推断一致。`homenet-web` 的第二个 uhttpd 实例 VmRSS 约 0.8 MiB（804–844 kB），VmHWM 920 kB。离线测量（Docker，linux/amd64 静态二进制）中 `homenet sync` 峰值约 11.7–12.0 MiB，其中 `homenet help` 本身约 10.9 MiB。
- `acme-renew.sh`：对未到期证书执行 `renew --force` 后若回滚，之后的定时续期判为未到期而不会自愈，见 [docs/acme-renew.md](docs/acme-renew.md)。
- 1.2.0 的出口探测限流、VPS 清理计数、弱网预设与命令行告警码四项已在本版本修复（见上文）；`.local` SNI 沿用、第 0 条 QUIC 拒绝规则，以及 1.1.0 的 HY2-F2、UDP 端口需手动放行与沿用 1.0.0 的主题问题仍然有效。
- **v1.3.1 计划**：证书配对检查不再提示输入口令（加密私钥直接拒绝）并补充部署失败提示；`--uninstall` 清理残留的 `*.new` 暂存文件，命令模板中的脚本路径加引号；控制台端到端测试补充 `intent_set` / `task_start_apply` 载荷断言；运行环境检测的归因说明与部署 / 续期并发的文档说明；LuCI 状态卡片无权读取 `homenet_web` 配置时给出安装提示；日志、代码注释中残余的非中性用语，以及 `homenet-web` 内 `qr.js` 文件头注释的来源说明（该文件为本项目原创）。

## 1.2.0（2026-12-03）

包版本：`homenet` 1.0.0-24，`luci-app-homenet` 1.0.0-18（rpcd ACL 的 admin 组新增 `task_start_vps_cleanup`）。许可：GPL-3.0-or-later。

### 新增

- ubus Contract v2（`homenet` 1.0.0-24，v1.2.0 B4）：只做增量，方法数 21 → 22；旧版 LuCI（1.0.0-16）对接新后端照常可用。新增测试以 dev@4924468 录制的 v1 金标准逐一调用 v1 方法与 v1 参数，结果除下列新增键外完全一致。
  - 契约版本：`status` 与 `intent_get` 新增 `contract: 2`，供 LuCI 判断后端是否支持 Contract v2；原有键含义不变。
  - 新方法 `task_start_vps_cleanup`（admin 组）：在白名单内的 VPS 上执行 `deploy-node.sh --remove <协议> --vps-id <id>` 或 `--uninstall`。参数为封闭集合 `vps_id`、`mode`（`remove` / `uninstall`）、`protocol`（`remove` 必填，`uninstall` 不允许）、`confirm`、`deploy_pat`（与一键部署相同，只经匿名管道传递，从不落盘或回显）。`confirm` 必须恰好等于 `vps_id` 的十进制字符串（例如 `"7"`，不允许空格、正负号或前导零），否则返回 `E_CONFIRM`；参数形状错误、未知键或缺少键返回 `E_INVALID_PARAM`，字段值错误返回 `E_VALIDATION`（带字段路径）；意图存在且已配置 Nezha 时，不在白名单内的 `vps_id` 返回 `E_NOT_FOUND`，意图缺失或未配置 Nezha 时返回 `E_VALIDATION`（路径为 `intent` 或 `nezha`）；有未完成事务时返回 `E_PENDING_TX`；已有任务在运行时返回 `E_BUSY`。复用部署的三个阶段（令牌范围预检、sha256 校验上传、固定命令模板），不改防火墙、不拉取、不导入、不应用，也不删除路由器上已导入的节点。任务结果为 `{mode, protocol, removed[], export_deleted, export_nodes_left, router_nodes_left}`，`router_nodes_left > 0` 时附带 `hint`，提示在 LuCI 中手动删除这些节点。
  - `task_start_vps_deploy` 的 Hysteria2 允许自定义 `sni`：规则与 `deploy-node.sh` 的 `hy2_name` 相同（仅小写、至少两级、每级 1–63 字符、总长不超过 253、不能是 IP、不含敏感词与任何元字符）；`dest` 仍须为空。任务结果新增 `sni_changed`：为 `true` 表示证书、pin 与 auth 已整组重新生成，客户端需重新导入节点。
  - `task_start_probe` 新增可选参数 `scope`（`active` | `all`）与 `groups`（逗号分隔，最多 4 个组）。`scope: "active"` 只探测 `Proxies`、`🤖 AI专用`、`💎 高质量IP专用` 的当前选择，不做全量测速。带 `scope` 或 `groups` 的调用在服务端限流为每 60 秒一次（状态文件 `/tmp/homenet/probe-cooldown`），超限返回 `E_RATE_LIMIT` 与 `retry_after_s`；不带这两个参数的 v1 调用行为不变、不受限流。
  - `task_status` 新增可选的 `result` 对象（只在任务给出结构化结果时出现）。`sync` / `apply` 的结果含 `warn_codes`（已编译或绑定代际的 `warn` 检查项代码，已排序，只含代码）；v4 apply 失败并自动恢复时另含 `attribution`：`egress_chain`（最多 3 跳）、`providers`（`[{name, nodes, status}]`，`status` 为 `ok` / `empty`）与 `restored_snapshot`，只含名称与数量。两者在 `task_status` 顶层保留同名别名。
- 网络环境预设（v1.2.0 B4）：意图新增可选 `general.network_preset`（`standard` | `weak`）。`weak` 把策略组探测间隔下限提到 600 秒（错开与订阅 `health-check` 均基于该值）、`url-test` 容差提到 100；`standard` 或不填时不改变编译结果，意图 `schema_version` 不变。
- 纯自建模式（`homenet` 1.0.0-22，v1.2.0 B2）：意图中的 `airports` 可以为空或省略（airports: 0），意图 `schema_version` 不变，已有意图仍然有效。此时意图必须至少有一个自建节点（否则报 `airports` / `required`），并设置 `general.default_landing_pool`（否则报 `required`）；中转节点没有可用的订阅前置，会被拒绝（`self_nodes[i].via` / `conflict`，只报这一项）；`via` 为 `null` 的中转节点仍报 `self_nodes[i].via` / `required`。编译结果为 `proxy-providers: {}`，不生成订阅组、`🚀 标准前置` / `💰 低成本前置` 与 `🌐 全局FALLBACK`；`Proxies` 只包含默认落地池，`成本优化` 回落到 `Proxies`。v4 探活在纯自建模式下跳过订阅节点数检查（记为 `NOT_RUN`），就绪等待也不再等待订阅。至少有一个上游订阅的意图编译结果不变。G2 新增纯自建配置 `v4-selfhosted-base.yaml`，在 v1.19.2 与 v1.19.34 两个内核上执行 `mihomo -t`。
- 上线失败归因（`homenet` 1.0.0-22，v1.2.0 B2）：v4 探活最后一次失败时（不在每次重试时重复），任务日志额外给出“失败归因”警告行：从本机控制面读取的 `Proxies` 当前选择链（例如 `Proxies → ✈️ S-a → HK 01`，最多 3 跳），以及每个订阅 `sub_*` 当前加载的节点数（为 0 通常表示订阅拉取失败或被拒，例如 HTTP 403）；回滚前还会记录配置中 `Proxies` 的成员。日志只包含组名、节点名和数量，不含订阅地址、令牌或服务器地址，每行都经过脱敏。
- 中转单点告警（`homenet` 1.0.0-23，v1.2.0 B3）：`render_report` / `audit_v4` 新增 `relay_spof` 告警（`warn`，路径为 `groups.✈️ S-<订阅源>`）。中转节点的 `dialer-proxy` 组只能到达一个上游订阅时，称该节点依赖这个订阅前置；以下任一情况成立时对该订阅前置报一条告警（两项同时成立也只报一条）：
  - 默认落地池（`Proxies` 的第一个成员）只包含依赖同一订阅前置的中转节点（或该上游订阅本身），没有直连自建节点、依赖其它订阅前置的节点等独立出口。`Proxies` 的订阅上游只在整个落地池都不可用时才接管，所以不算独立出口。
  - 现有业务组中超过一半以同样方式依赖同一订阅前置。
  - 高风险业务组（`🤖 AI专用` / `💎 高质量IP专用`）不参与判断，也不出现在告警中，仍保持失败即拒绝（fail-closed）。
  - 该告警不阻止应用（`can_apply` 仍为 `true`），与其它告警一样需要在 LuCI 预检结果中勾选“我已知晓上述告警项”后才能应用；它不改变编译出的配置，默认配置不会触发。只有一个上游订阅、且所有自建节点都是经该订阅前置的中转节点时一定会报出，这是预期行为；增加一个直连自建节点，或再加一个上游订阅作为另一条前置，告警即消失。
- LuCI v1.2.0 界面（`luci-app-homenet` 1.0.0-17，v1.2.0 U1，无 Go 改动）：
  - 契约检测：只有当 `intent_get` / `status` 返回 `contract: 2` 时，才显示下列 Contract v2 控件；后端较旧时全部隐藏，原有界面与流程保持不变。前端注册方法增至 22 个。
  - 网络环境预设：「线路与分流」新增全局「标准有线 / 弱网 / 蜂窝」单选（`general.network_preset`：`standard` | `weak`），只修改草稿，经原有「检查并生效」发布。
  - 纯自建：没有订阅时，订阅卡片显示「纯自建 · 无订阅」与默认落地池；缺少自建节点或默认落地池时给出提示，最终以后端校验为准。
  - 中转单点：预检结果含 `relay_spof` 时，用中文说明共用的订阅前置、影响与建议的独立出口；高风险业务组显示「保持 fail-closed」，不提供旁路。
  - 应用确认：确认弹窗新增预计中断时长参考（应用约 26–38 秒，失败自动回滚约 13–19 秒，均为实测区间）。应用结束为「已恢复（APPLY_FAILED_RESTORED）」时，v2 后端下显示归因面板：出口链、各订阅节点数与状态，以及已恢复的快照。
  - VPS 清理（管理员）：「维护与同步」新增「VPS 清理」，可移除单个协议（`--remove vless-reality|hysteria2`）或完全卸载（`--uninstall`）；须输入 VPS 编号确认（后端复核，不匹配时提示「确认编号不匹配」）。弹窗注明：不会自动应用、路由器侧节点需在 LuCI 手动删除、不修改防火墙。一次性部署令牌与一键部署相同：提交即清空，不落盘。
  - 自定义 Hysteria2 SNI：一键部署选择 hysteria2 时可填写 SNI（可留空），前端按部署脚本 `hy2_name` 的规则逐条提示；填写后提示会重新生成证书与 pin、所有客户端须重新导入，结果中 `sni_changed` 为真时再次提示。不提供 CA 指纹输入（推迟到 v1.3）；凭据仍只写，不可查看。
  - 当前出口探测：「概览」新增「探测当前出口」（`task_start_probe {scope: "active"}`），只探测正在使用的路径；收到 `E_RATE_LIMIT` 时按服务端给出的 `retry_after_s` 禁用按钮并倒计时。原「连通性探测」保持不变。
- 新增 [故障排查](docs/troubleshooting.md)：高通 ECM / SFE / PPE 硬件加速与 `flow_offloading` 和 TUN 模式冲突、插件 IPv6 开关与 YAML `ipv6:` 不一致、单条蜂窝上行下 `tcp-concurrent` 与路由器本机代理造成的流量放大。

### 变更

- v4 防雪崩默认值（`homenet` 1.0.0-21，v1.2.0 B1）：
  - 每个非 `select` 策略组新增 `timeout: 5000` 与 `max-failed-times: 5`：单次探测最长 5 秒；经该组的连接失败累计 5 次时触发一次强制健康检查（并非直接判定节点不可用）。两个值与 Mihomo 默认值相同，显式写出是为了在不同内核版本间保持稳定；只写在策略组上，订阅 `health-check` 保持原样（没有证据表明 v1.19.2 内核在订阅 `health-check` 中接受这两个键）。`lazy: true` 原本就写在所有非 `select` 组与订阅 `health-check` 上，此次补充回归测试锁定。
  - 各策略组的探测间隔错开：在 `health_interval_s`（默认 300）的基础上，按组名哈希（FNV-1a）加一个不超过 ±10% 的固定偏移，结果限制在 [60, 3600] 秒，例如 300 秒对应 270–330 秒。同一意图每次编译结果相同；显式列出成员的策略组不再同时探测。只通过 `use` 引用订阅的 `url-test` 组（`✈️ S-*`）仍由订阅 `health-check` 按原间隔探测。
  - 裁剪未使用的地区组：没有被任何规则、子规则、其它策略组或节点 `dialer-proxy` 引用的地区组（`<地区>-<订阅>` 与 `<地区>-主备`）以及空的地区组，会在不变量检查之前反复裁剪，直到没有可裁剪的组为止；中转节点通过 `via.region` 固定的地区组保留，并且仍通过 I-3 检查。面板（Mihomo / OpenClash 仪表盘）因此不再列出未使用的地区组与 `-主备` 组；这些组此前没有承载任何流量，分流结果不变，只减少无用的探测。
  - 已应用旧配置的路由器重新执行 `sync` / `apply` 后生效。
- LuCI 界面 QA 与视觉打磨（`luci-app-homenet` 1.0.0-18，v1.2.0 U2，无 Go 改动，ACL 不变）：
  - 禁用按钮（冷却中的「探测当前出口」、未勾选确认的「应用」、未输入确认编号的「执行清理」等）在浅色与深色宿主主题下文字对比度均 ≥ 4.5:1，并以虚线边框和禁用光标与可用按钮区分；告警框内的徽标改用不透明底色，深色主题下对比度 ≥ 4.5:1。
  - 技术日志与导出的 YAML / JSON 自动换行，超过最大高度时在块内滚动；390 px 等窄屏下底部按钮栏与「有未发布的修改」操作栏离视口底部留出间距（含系统安全区），弹窗与操作栏完整位于视口内。
  - 编辑弹窗中标签位于输入框上方并增加行距；卡片中相邻按钮留出间距，「+ 入站」按钮不再被拉伸；弹窗内按钮的焦点框只在键盘操作时显示（`:focus-visible`），键盘可达性不变。
- 代码注释与测试（v1.2.0 B0）：`ruleTarget` 注释说明只处理 `AND` 逻辑规则并缩短到每行不超过 100 列，新增畸形逻辑规则测试；产品行为不变。

### 修复

- **UI-F32**（1.1.0 已知问题）：宽度 ≤ 560 px 时所有弹窗改为底部弹层（全宽，最高 92vh），表单为单列（标签在上），底部按钮栏固定且等宽、高度 ≥ 40 px；390 px 下部署弹窗行高过大的问题已修复（`luci-app-homenet` 1.0.0-17）。
- LuCI（PR #37 评审 P2，`luci-app-homenet` 1.0.0-18）：探测成功后不再由前端自行启动 60 秒倒计时，只按服务端给出的 `retry_after_s` 倒计时；「执行清理」按钮跟随确认编号，事务状态刷新后也不会在编号不匹配时被重新启用；上线失败归因面板只在 Contract v2 后端显示，v1 后端的界面与行为保持不变。

### 已知问题与限制

- **实机门禁覆盖边界**：`task_start_vps_deploy` / `task_start_vps_cleanup` 经路由器 → Nezha 面板（MCP）→ VPS 的端到端路径未在实机上执行（测试设备没有 Nezha 面板与 PAT）。VPS 侧脚本已用相同参数直接验证，路由器侧门禁已在实机验证，端到端路径由单元测试覆盖。弱网预设的 `tolerance: 100` 在纯自建配置的实机渲染中无法观察（没有 `url-test` 组）。
- **出口探测限流**：所有带 `scope` / `groups` 的调用共用同一个 60 秒冷却计时，不区分范围；冷却在任务启动前计入，因已有任务运行而返回 `E_BUSY` 的调用同样会占用冷却。`groups` 必须是逗号分隔的字符串，传 JSON 数组返回 `E_INVALID_PARAM`；组名不与现有策略组核对，不存在的组记为 `NOT_RUN`。
- **VPS 清理计数**：`--remove` 后结果中的 `router_nodes_left` 统计路由器上从该 VPS 导入的全部节点，而不只是被移除协议的节点，因此「在 LuCI 中手动删除」的提示可能多报。
- **弱网预设**：只对全局 `health_interval_s` 设 600 秒下限；单个上游订阅显式设置的低于 600 秒的 `health_interval_s` 保持原值。
- **命令行不显示告警码**：`homenet sync` / `apply` 不打印 `relay_spof` 等告警码；可在 LuCI 预检结果与 `task_status.warn_codes` 中查看。
- **内存**：在一台空闲时可用内存约 47 MiB（MemAvailable 48,112 kB）的 OpenWrt 21.02 兼容衍生版设备上，`sync` 的配置检查期间 MemAvailable 短暂降到约 11.3 MiB（11,536 kB），未发生 OOM。
- 1.1.0 的 `.local` SNI 一项：新部署使用 `.internal` 名称；已有的 `.local` 节点按设计继续沿用（不会静默轮换），如需改名可先 `--remove hysteria2` 再重新部署，或指定自定义 SNI（VPS 上的 `--sni`，或 Contract v2 下 LuCI 一键部署中的 SNI；都会生成新证书与新 pin，客户端需重新导入）。
- 第 0 条 QUIC 拒绝规则位于所有规则之首（与 v3 相同），自定义规则无法单独放行 UDP/443。
- 1.1.0 的其余已知问题（HY2-F2、UDP 端口需手动放行以及沿用 1.0.0 的主题问题）仍然有效；UI-F32 已在本版本修复。

## 1.1.1（2026-12-02）

包版本：`homenet` 1.0.0-20，`luci-app-homenet` 1.0.0-16（`luci-app-homenet` 与 1.1.0 相同）。许可：GPL-3.0-or-later。

### 新增

- VPS 节点清理（`homenet` 1.0.0-18，PR #28）：`vps/deploy-node.sh` 新增两个仅限操作员在 VPS 上手动执行的幂等清理模式——`deploy-node.sh --remove vless-reality|hysteria2 [--vps-id ID]` 与 `deploy-node.sh --uninstall`。`--remove` 先按需执行旧导出迁移（保留另一协议节点），再停止并禁用该协议的**唯一**单元（从不使用通配符或其它单元），用剩余节点原子重建导出（临时文件 + `chmod 600` + `mv`，`nodes_sha256` 与部署路径一致；最后一个节点时删除导出而非写空数组），最后删除该协议的配置 / 凭据 / 状态；`--uninstall` 在移除两个协议后删除其余托管文件，并仅在目录为空时 `rmdir` 各托管目录。清理路径不依赖 `ss` / `ip` / `curl` / `unzip`，持排它锁，从不修改防火墙，也不触碰无关单元或文件（如 `xray.service`、`/usr/local/bin/xray`）；路由器侧已导入节点与 LKG 缓存不受影响（需在 LuCI 手动删除）。
- Hysteria2 证书名 `--sni <主机名>`（`vps/deploy-node.sh`，仅限操作员在 VPS 上手动执行）：与封印组同名则沿用，名称不同则整组重新生成（新证书、新 pin 与新 `auth`，输出「replaced」，客户端需重新导入）；之后路由器的 `--sni ''` 会沿用该自定义名称。校验与 Go `vault.ValidDomain` 等价，另要求至少两个标签、仅小写、非 IP 字面量、不含私密材料相关词，元字符 / 引号 / 空格 / 控制字符 / 非 ASCII 字节一律拒绝且不改任何文件。路由器路径在 v1.2.0 Contract v2 之前仍无法发送自定义 Hysteria2 `sni`（`nezha.DeployRequest.Validate` 拒绝）；证书仍为自签、依赖 pin，ACME 不在范围内。

### 变更

- Hysteria2 新生成的随机证书名改为 `[a-z][a-z0-9]{7,11}.internal`（原为 `.local`）。旧版本留下的、与封印一致的 `.local` 组继续沿用，重复部署时证书、私钥、env、封印以及导出的 `fingerprint` / `sni` 均逐字节不变、不重启（「export unchanged」）；只有在没有有效封印组时（首次部署、`--remove hysteria2` / `--uninstall` 之后、不完整或不一致的组被替换时）才生成 `.internal` 名称。Reality 路径逐字节不变。
- 清理细节（PR #28 评审跟进）：回收陈旧清理锁时，若改名后的锁已不是先前观察到的那把，放回只用 `mkdir` 新建锁目录再移回 pid 文件，从不把目录 `mv` 进中途出现的 `cleanup.lock`（不会嵌套），`mkdir` 失败则删除改名的旧锁并报错退出；`--uninstall` 在删除脚本自身之前清除遗留的 `cleanup.lock.stale.*`；清理模式重复给出 `--vps-id` 报错 `duplicate --vps-id`（退出码 1，不改任何文件）。`homenet` PKG_RELEASE 保持 18。
- 运行环境检测低内存保护（`homenet` 1.0.0-19）：已知可用内存低于 48 MiB 时，`doctor --env` 与 `sync` 不再派生内核 `-v` 子进程（与 `-t` 探测共用同一阈值），内核版本保持 `null`、版本类型与能力为 `unknown`、不产生内核相关代码，`doctor --env` 的 `probe_state` 为 `skipped_low_mem`（事务进行中为 `skipped_busy`）；无法读取内存信息时仍照常执行 `-v`。`status.env` schema v1 与 33 个封闭代码不变。
- 运行环境检测与 `inspect_ports` 等重复路径中的正则改为包级预编译，输出逐字节不变。
- Alpha 内核的 `core.version` 继续为 `null`：Alpha 的 `-v` 输出只有提交哈希而非版本号，schema v1 冻结为 `null` 或 `vX.Y.Z`，以 `core_version_alpha` 提示（仅补充代码注释与测试）。
- 文档：`docs/nezha-export.md` 第 8 节补充并发清理的竞态说明与遗留空 `cleanup.lock` 的手动处理方法（PR #29 评审跟进）。
- 21 个 ubus 方法及其参数形状、rpcd ACL 均无变化。PR #28、#29 未改动路由器侧 Go 代码，当时 `./cmd/homenet` 产品二进制与 1.0.0-17 逐字节一致（CI 双架构比对）；此后 1.0.0-19（PR #30）与 1.0.0-20 修改了 Go 代码，产品二进制随之变化。

### 修复

- v4 编译输出恢复与 v3 模板一致的第 0 条规则 `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT`（`homenet` 1.0.0-20，E2）：此前 v4 配置缺少该规则，优先尝试 QUIC / HTTP3 的原生客户端（如 ChatGPT 桌面端 / 移动端）在 fake-ip 下 UDP/443 流量可能被黑洞，浏览器则会回落 TCP。该规则位于所有规则之首（先于自定义、隧道与私网 / 本地直连规则，与 v3 顺序相同）、先于任何策略组规则与 `MATCH`，计入 C1 段，C1–C10 顺序检查不变；Hysteria2 等出站 UDP 传输由内核自身拨号，不经规则匹配，不受影响。已应用旧配置的路由器重新执行 `sync` / `apply` 后生效。
- 测试：`TestCLISignalCleansPrecheckTemp` 的内核桩进程由 `sleep 30` 改为 `sleep 53`，避免被并行运行的 `internal/txn` 测试中的 `pkill -f "sleep 30"` 误杀（与 T-FLAKE-1 同类的潜在偶发失败，PR #30 评审跟进，仅改测试）。
- 测试：修复偶发失败的 `TestRunInheritCtxCancelKills`（T-FLAKE-1）：其子进程 `sleep 30` 会被并行运行的 `internal/txn` 测试中的 `pkill -f "sleep 30"` 提前杀掉；改用不会被匹配的子进程，并断言错误为超时、耗时不早于截止时间、子进程已被回收（仅改测试）。

### 已知问题

- 1.1.0 的 `.local` SNI 一项：新部署已改用 `.internal` 名称；已有的 `.local` 节点按设计继续沿用（不会静默轮换），如需改名可先 `--remove hysteria2` 再重新部署，或用 `--sni` 指定新名称（两者都会生成新证书与新 pin，客户端需重新导入）。
- 第 0 条 QUIC 拒绝规则位于所有规则之首（与 v3 相同），自定义规则无法单独放行 UDP/443。
- 1.1.0 的其余已知问题（HY2-F2、UDP 端口需手动放行、UI-F32 以及沿用 1.0.0 的主题问题）仍然有效。

## 1.1.0（2026-12-02）

包版本：`homenet` 1.0.0-17，`luci-app-homenet` 1.0.0-16。许可：GPL-3.0-or-later。

### 新增

- 运行环境检测（`homenet` 1.0.0-15，PR #22）：`homenet doctor --env`（含内核 `-t` 能力探测，可用内存低于 48 MiB 或事务进行中时跳过）与每次 `sync` 结束时，只读检测 OpenClash、内核版本与能力、依赖、防火墙、空间与内存，结果以 33 个封闭代码原子写入缓存 `/tmp/homenet/envcheck.json`（0700 / 0600）；`status` 只读取该缓存并以 `status.env` 字段返回（schema v1，不派生进程、不写文件）；LuCI 概览新增「运行环境」卡片（E6）。
- 自建节点支持 Hysteria2（`homenet` 1.0.0-16，PR #23）：凭据库 `node` 类型支持 `protocol: hysteria2`，必填 `password` 与证书指纹 `fingerprint`（证书 DER 的 SHA-256，64 位小写十六进制），可选 `sni`、`up` / `down`（整数 Mbps）。编译输出 `type: hysteria2`、`alpn: ["h3"]` 与 `fingerprint` 证书指纹 pin，从不输出 `skip-cert-verify`；最低内核 v1.19.2。
- 一键 VPS 部署支持 Hysteria2（`homenet` 1.0.0-17，PR #25）：VPS 脚本改为通用的 `vps/deploy-node.sh`，新增 `--protocol vless-reality|hysteria2`（VLESS-Reality 行为不变）。Hysteria2 由 VPS 本机用 `xray tls cert` 签发自签证书（随机中性主机名，不冒充任何真实站点），指纹由 `xray tls hash` 计算；证书与私钥只留在 VPS（0600），导出只含客户端字段；重复部署沿用已有凭据。防火墙只检测并报告（`firewall: ok|action_required|unknown udp/<端口>`），从不修改。从旧版 `deploy-vless-reality.sh`（1.0.0-9 至 16）部署过的 VPS 升级时，旧版 `nodes.v1.json` 导出中的节点会自动迁移为各协议状态，原有 VLESS 节点不丢失；导出损坏时报错退出、不改文件。
- `homenet nezha export --vps <id> [--node <名>…]` 命令行（PR #25）：打印已缓存导出中 Hysteria2 节点的 `hysteria2` 分享链接，只含 `pinSHA256=<指纹>`（可选 `sni`），不含 `insecure`。
- LuCI V6（`luci-app-homenet` 1.0.0-16，PR #24，零后端改动）：一键部署新增协议下拉（vless-reality / hysteria2），hysteria2 隐藏 SNI 与回落目标，并提示需在 VPS 防火墙手动放行 UDP 端口；自建节点凭据按协议显示字段，hysteria2 提供证书指纹（前端预校验 64 位小写十六进制）与上行 / 下行（1–65535 Mbps），只提交当前协议的字段。

### 变更

- `doctor` 的 `MEM_WARN_MB` 默认值由 64 改为 24，与运行环境检测的低内存阈值一致；显式设置的值仍然优先（PR #22）。
- `task_start_vps_deploy` 的 `protocol` 接受 `vless-reality` / `hysteria2`（Hysteria2 要求 `sni`、`dest` 为空），参数键不变（PR #25）。
- 21 个 ubus 方法及其参数形状、rpcd ACL 均无变化。

### 修复

- 凭据库拒收带 zone 的 IPv6 主机（如 `fe80::1%eth0`）（PR #25）。
- LuCI：亮色主题下 `--hn-bad` 固定取色，不再受宿主主题变量影响（UI-F30，PR #22）；审计中 `unknown` 状态行改用弱化色（UI-F31，PR #24）。

### 安全

- `homenet` IPK 内附 `LICENSE` 与 `THIRD_PARTY_NOTICES.md`（安装到 `/usr/share/doc/homenet/`，含静态链接的 Go 标准库与 go-yaml 许可原文），CI 逐字节比对；`luci-app-homenet` 依赖 `homenet`，自身声明 GPL-3.0-or-later 并保留 nezha-dash 致谢（PR #21）。
- Hysteria2 节点字段集封闭，拒收 `skip-cert-verify`、`insecure`、`obfs`、`obfs-password` 等；路由器侧始终按证书指纹 pin 校验，从不写入 `skip-cert-verify`（PR #23）。
- VPS 上 Hysteria2 的证书、私钥与状态整组生成并以封印文件校验，不完整或不一致时整组重新生成（PR #25）。

### 构建

- `luci-app-homenet` 构建时对打包的 `www/` JS / CSS 做保守精简（只删整行注释、缩进、行尾空白与空行，保留换行与首行致谢），git 中的源码不变；遇到可能被误改的输入（模板字符串、续行、CR、注释与代码交错等）直接构建失败；`build-ipk.sh` 与 SDK Makefile 共用 `strip.awk`；CI 校验精简前后 token 序列一致，并对解包后的载荷跑 UI 测试（PR #21、#22）。
- CI：G2 门禁的 `mihomo -t` 改用离线合成的最小 GeoSite / GeoIP 数据，不再在运行时下载（T-FLAKE-2，PR #23）。

### 已知问题

- **HY2-F2**：官方 Hysteria 客户端遇到自签证书时，只用分享链接会因证书链校验失败而无法连接；需要把 VPS 的证书导入为受信 CA，或在分享链接的 pin 之外再加 `insecure=1`。即使加了 `insecure=1`，证书指纹 pin（`pinSHA256`）仍然严格校验，指纹不符照样拒绝连接（已在实机上用官方 Hysteria v2.14.0 客户端验证）。路由器侧 Mihomo 内核使用 `fingerprint` pin，不需要任何放宽。
- **`.local` SNI**：Hysteria2 自签证书与客户端 SNI 使用随机生成的 `.local` 主机名，在公网 QUIC 握手中可能比较显眼；计划在后续版本中评估改进方案（例如可选使用自有域名与受信 CA 签发的证书）。
- **UDP 端口需手动放行**：Hysteria2 使用 UDP。部署脚本只检测并报告主机防火墙状态（`firewall: ok|action_required|unknown udp/<端口>`），看不到云厂商的安全组，从不修改防火墙；需要在 VPS 防火墙和云安全组中手动放行对应的 UDP 端口。
- **UI-F32**：Argon 主题在 390 px 宽度下，部署弹窗每一行都偏高，需要较多滚动。
- 沿用 1.0.0：Argon 亮色主题下宿主自带提示框的对比度偏低；Design 主题在 LuCI 2 下不可用（主题自身问题）；主题明暗跟随目前只按 `rgb()` / `rgba()` 判定宿主背景亮度，`color(srgb …)`、`oklch()`、`display-p3` 或半透明背景可能误判。

## 1.0.0（2026-12-01，首个公开正式版）

包版本：`homenet` 1.0.0-13，`luci-app-homenet` 1.0.0-13。许可：GPL-3.0-or-later。

### 新增

- Go 实现的 `homenet` 后端（V2 主线）：v4 意图与凭据库、声明式编译器（不变量与规则顺序校验、暂存代际）、`audit_v4` / `render_report` 只读报告。
- 外部回连入站：`local` / `public` 监听隔离、凭据轮换与导出（`uri` / `clash-node` / `clash-portable` / `json`）。
- Nezha V2 只读拉取与手动导入；经 Nezha 推送的一键 VPS 部署（PR #6、#8）。
- `intent_get` 暴露节点模式枚举，供界面选择节点模式（PR #9）。
- 远端 DNS 跟随落地代理组：按规则顺序生成 `nameserver-policy`，DNS 段纳入漂移检查（PR #16）。
- LuCI 1 / LuCI 2 双支持；nezha-dash 风格仪表盘、快照卡片、可读任务状态与可折叠技术日志（PR #11、#15）。
- 中英双语 README（PR #17）。

### 变更

- `apply` 事务化发布：加锁、预检、带校验的白名单快照、原子发布与探活，失败或收到信号时自动回滚；退出码 0 / 1 / 2 / 3。
- LuCI 界面跟随宿主主题亮度（`.hn-dark`）（PR #18）。

### 修复

- OpenClash Smart 将 `url-test` / `load-balance` 改写为 `smart` 时，v4 漂移检查只容忍这一种改写（PR #14）。
- 首次 v4 apply 时复用 URL 完全相同的 v3 订阅缓存作为种子，失败只告警（PR #13）。
- LuCI 1 下的 ubus 授权调用（PR #1）。

### 安全

- 公开仓卫生：移除注释与文档中的厂商名称（PR #10）。
- 新增根目录 `THIRD_PARTY_NOTICES.md`，保留静态链接的 Go 标准库与 go-yaml 许可原文。

### 构建

- 可复现 IPK 构建（固定 `SOURCE_DATE_EPOCH`、排序 tar、数值属主、`gzip -n`），CI 双构建 sha256 一致性校验；构建需要 GNU tar（PR #18）。
- CI 测试稳定性加固（PR #12）。

### 已知问题

- Argon 亮色主题下，宿主自带提示框的对比度偏低。
- Design 主题在 LuCI 2 下不可用（主题自身问题）。
- 主题明暗跟随目前按 `rgb()`/`rgba()` 计算宿主背景亮度；若宿主主题使用 `color(srgb …)`、`oklch()`、`display-p3` 或半透明背景，明暗判定可能有误（当前 Bootstrap 与 Argon 不受影响），留待后续版本。

---

以下 0.x 条目属于预发布阶段。

## 0.3.1（dev · P0/P1 安全与稳定性加固 + 9 项核心功能）

- **阶段 1（P0 安全加固）**：PAT 域名白名单与防跨域重定向、`rollback` SHA256 与隔离预解压防穿越、OpenClash 默认 `localhost` 监听分离与 `doctor` 动态端口解析、Xray 新旧版密钥解析兼容（排除 `Password`/`Hash32`）与条件启用 `support-x25519mlkem768`。
- **阶段 2（P1 逻辑修复 + sing-box 稳定性）**：`homenet apply` 事务预检与自动回滚、7 层分层探活、严格 YAML 子集与双文件事务写入、多源私有规则合并校验、`fw3/fw4` 深度只读检测（`UNKNOWN` 显式上报）、真实 RFC 5389 STUN 探测（3478/19302）、`singbox-manager.sh` 固定 digest 与完整回滚。
- **阶段 3（9 项核心功能）**：Docker 官方源安装、VLESS REALITY 完整生命周期、TLS ACME 证书管理、Xray 多用户 UUID CRUD、`US-Self-`/`AP-Self-` 命名与链式中转自动适配、OpenClash 完整 YAML 导出、统一备份管理、安全审计与网络诊断闭环。
- **阶段 4（CI 与路线图）**：升级 `.github/workflows/validate.yml`（固定工具版本、ShellCheck、单测、YAML 校验、敏感扫描、合成渲染与 Xray/sing-box 配置校验），在 `docs/ROADMAP.md` 明确将 Hysteria 2、AnyTLS、TUIC v5、Shadowsocks 2022 标记为 Out of Scope。

## 0.3.0（dev · 声明式架构重构）

- 重构为“结构化单一数据源（`openclash/secrets.example.yaml`）+ 五命令统一入口（`homenet`）”架构，固化 20 组二进制 `.mrs` 规则集。

## 0.1.0（初始化测试版）

- 建立家庭网络工具仓库及中文文档，收录 sing-box Docker Manager v1.0 基础测试版。
