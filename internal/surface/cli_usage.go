package surface

// cliUsage is the `homenet help` text (v2.0.0: one section, v4 only).
const cliUsage = `HomeNetwork-Toolkit 统一运维入口 (homenet)

用法:
  homenet                                  进入交互式菜单
  homenet <子命令> [参数] [--dry-run]      子命令直通模式

开始使用（在控制台中操作更方便：LuCI「服务 → HomeNet」或独立控制台）:
  adopt inspect|preview                    只读预览如何接管路由器上现有的 OpenClash 配置
  adopt apply --confirm <确认码>           备份后接管（失败自动撤销）
  adopt restore                            恢复接管前的原配置

日常命令:
  sync [--dry-run]                         编译意图 -> 结构校验 -> 内核 -t 预检 -> 暂存代际（不改现网）
  apply [--generation <id>] [--window]     备份 -> 发布 -> 探活（失败自动回滚）；需要重启的改动须 --window 确认维护窗口
  rollback [快照文件] [--dry-run]          恢复最近（或指定）快照并重载 OpenClash
  doctor [--offline | --env]               一键只读体检（内存 / 端口与防火墙 / DNS / 节点 / 规则集 / 网络 / 安全）
  backup list | verify <快照> | prune [--keep N]   快照列表 / 校验 / 清理
  refresh                                  立即经控制器更新 GeoIP / GeoSite（Smart 内核且开启 LightGBM 时含模型）
  cron install | remove | status           每周数据更新任务（默认安装）
  tidy [--json] [--apply]                  预览（或执行）自定义规则整理：公开规则集链接移出凭据库、删除重复规则
  probe [配置]                             对生效配置执行一次探活

配置与凭据:
  intent show | validate                   意图文件查看与校验
  secret list                              凭据库（只显示脱敏元数据）
  inbound rotate|export ...                入站回连密钥轮换与导出
  nezha status | pull | import            Nezha 只读拉取节点导出并手动导入
  vps deploy ...                           经 Nezha 一键部署节点（部署 PAT 只从标准输入读取）

辅助选项:
  --dry-run                                预演模式（仅校验与打印变更计划，不写入现网目录）
  help, -h, --help                         显示本帮助信息
`
