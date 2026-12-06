# 备份与快照恢复（Backup）

快照与恢复全部由 `homenet`（Go 二进制）完成，路由器上不运行任何 shell 脚本：

- `homenet apply` 在发布前生成白名单快照（UCI `openclash` 与生效的 `HomeNet-v4.yaml`），探活失败或收到信号时自动恢复；
- `homenet rollback [快照文件]` 恢复最近或指定快照；
- `homenet backup list | verify <快照> | prune [--keep N]`：列出快照与受保护标记、只读校验 SHA256 与归档安全性、保留最新 N 份（pending / last / 进行中的快照永不删除）。

落盘规则：

- 快照写入 `/root/openclash_backups/openclash-backup-<时间>-<pid>-<8hex>.tar.gz`，附 `.sha256`，目录 `700`、文件 `600`；
- 严禁写入 `/tmp/`（OpenWrt 上为内存盘）。