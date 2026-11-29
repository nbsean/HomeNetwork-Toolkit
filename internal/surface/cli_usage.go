package surface

// cliUsage is the bash usage() heredoc (homenet:102-120), byte for byte.
const cliUsage = `HomeNetwork-Toolkit 统一运维入口 (homenet)

用法:
  ./homenet                                进入交互式菜单
  ./homenet <子命令> [参数] [--dry-run]    子命令直通模式

五大核心命令:
  init [--non-interactive] [--dry-run]     初始化 sec_providers(700) 与软链目录，从模板生成或增量补全 secrets.yaml(600)
  sync [--dry-run]                         拉取 Gist/私库高风险规则并校验 -> 渲染 landing_nodes 与主配置 -> 内核 -t 预检
  apply [--dry-run]                        备份 /etc/config 与 /etc/openclash 至 /root/openclash_backups/ -> 清 cache.db -> 切换 UCI 并探活（失败自动回滚）
  doctor [--dry-run]                       一键只读体检（内存/OOM、fw3/fw4 WAN 侧端口边界、Fake-IP/DNS、双模节点与 .mrs 规则集）
  rollback [backup_file] [--dry-run]       恢复最近（或指定）快照并重载网络与 OpenClash
  pull-vps <user@host> --node <名> [选项]  通过受限 SSH 拉取 VPS /etc/sing-box/client-params.json 并原子回填 secrets.yaml

辅助选项:
  --dry-run                                预演模式（仅校验与打印变更计划，不写入现网目录）
  help, -h, --help                         显示本帮助信息
`
