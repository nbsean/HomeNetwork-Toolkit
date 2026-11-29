# 备份与快照恢复（Backup）

## 目录边界

本目录定义跨模块快照落盘与自动回滚规范，由 `homenet`（Go 二进制）的 `apply` 与 `rollback` 子命令执行：

- **严禁写入 `/tmp/`**：OpenWrt 低内存路由器（378 MiB RAM）下 `/tmp` 为内存盘 `tmpfs`，备份归档严禁落盘 `/tmp`；
- **统一落盘 `/root/`**（目录 `700`、文件 `600`）：
  - OpenClash 完整快照（含 `/etc/config` 与 `/etc/openclash`）：`/root/openclash_backups/openclash-backup-<YYYYMMDD-HHMMSS>.tar.gz`；
  - VPS 节点配置备份：`/root/vps-backups/xray-config-<YYYYMMDD-HHMMSS>.tar.gz`；
- **自动回滚与手动回滚**：`./homenet apply` 探活连续失败时自动恢复当次快照；平时可执行 `./homenet rollback [backup_file]` 恢复最近或指定快照并重载网络与 OpenClash。
