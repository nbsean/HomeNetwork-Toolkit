#!/usr/bin/env bash
# ==============================================================================
# 统一配置备份管理脚本（/root/openclash_backups/ 与 /root/vps-backups/）
# 支持：list（列出快照）、verify（SHA256 + 安全归档审查）、prune（保留最近 N 份并保护 pending/last）
# ==============================================================================
set -Eeuo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKUP_DIR="${BACKUP_DIR:-/root/openclash_backups}"

log()  { printf '[backup-mgr] %s\n' "$*"; }
err()  { printf '[backup-mgr][ERR] %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
用法: backup-manager.sh <list|verify|prune> [参数]

子命令:
  list                  列出当前备份目录中的时间戳快照及受保护标记
  verify <ARCHIVE>      执行 SHA256 与安全归档白名单成员校验（只读）
  prune [--keep N]      保留最近 N 份快照（默认 2），强制保护 pending / last 引用的快照不被误删
EOF
}

is_same_lock_fd9() {
  local lock_file="$1"
  [[ -e "$lock_file" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$lock_file" <<'PY' >/dev/null 2>&1
import os, sys
try:
    st_fd = os.fstat(9)
    st_f = os.stat(sys.argv[1])
except OSError:
    sys.exit(1)
sys.exit(0 if (st_fd.st_dev, st_fd.st_ino) == (st_f.st_dev, st_f.st_ino) else 1)
PY
    return $?
  fi
  local id_fd id_f
  id_fd=$(stat -L -c '%d:%i' /proc/self/fd/9 2>/dev/null || true)
  id_f=$(stat -L -c '%d:%i' "$lock_file" 2>/dev/null || true)
  [[ -n "$id_fd" && "$id_fd" == "$id_f" ]]
}

acquire_prune_lock() {
  command -v flock >/dev/null 2>&1 || err "缺少 flock 命令，无法获取统一事务锁，拒绝执行 prune"
  mkdir -p "$BACKUP_DIR" || err "无法创建备份目录: $BACKUP_DIR"
  chmod 700 "$BACKUP_DIR" || err "无法收紧备份目录权限: $BACKUP_DIR"
  local lock_file="$BACKUP_DIR/.homenet.lock"
  if is_same_lock_fd9 "$lock_file"; then
    flock -n 9 || err "已有另一个 homenet 事务正在运行（锁文件: $lock_file）"
    return 0
  fi
  exec 9>>"$lock_file"
  chmod 600 "$lock_file" 2>/dev/null || true
  flock -n 9 || err "已有另一个 homenet 事务正在运行（锁文件: $lock_file）"
}

is_protected_snapshot() {
  local base="$1" marker ref
  for marker in pending last .tx-active-snapshot; do
    if [[ -f "$BACKUP_DIR/$marker" ]]; then
      ref=$(LC_ALL=C tr -d ' \011\015\012' < "$BACKUP_DIR/$marker")
      if [[ -n "$ref" && "$base" == "$ref" ]]; then
        return 0
      fi
    fi
  done
  if [[ -f "$BACKUP_DIR/tx-state.json" ]] && command -v python3 >/dev/null 2>&1; then
    ref=$(python3 - "$BACKUP_DIR/tx-state.json" <<'PY' 2>/dev/null || true
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fp:
        print(json.load(fp).get("snapshot", ""))
except Exception:
    pass
PY
)
    ref=$(printf '%s' "$ref" | LC_ALL=C tr -d ' \011\015\012')
    if [[ -n "$ref" && "$base" == "$ref" ]]; then
      return 0
    fi
  fi
  return 1
}

cmd_list() {
  if [[ ! -d "$BACKUP_DIR" ]]; then
    log "备份目录尚不存在: $BACKUP_DIR"
    return 0
  fi
  log "=== 快照列表 ($BACKUP_DIR) ==="
  ls -lh "$BACKUP_DIR"/*.tar.gz 2>/dev/null || log "暂无 .tar.gz 快照文件"
  for marker in pending last; do
    if [[ -f "$BACKUP_DIR/$marker" ]]; then
      log "受保护标记 [$marker] -> $(LC_ALL=C tr -d ' \011\015\012' < "$BACKUP_DIR/$marker")"
    fi
  done
}

cmd_verify() {
  local arch="${1:-}"
  [[ -n "$arch" ]] || err "verify 需要指定快照路径"
  local go_bin="${HOMENET_GO_BIN:-/usr/bin/homenet}"
  [[ -f "$go_bin" && -x "$go_bin" ]] || err "verify 需要 Go 引擎，但未找到可执行文件: $go_bin（可设置 HOMENET_GO_BIN；不回退 python）"
  "$go_bin" __engine safe-restore "$BACKUP_DIR" "$arch" / --dry-run
}

cmd_prune() {
  local keep=2
  if [[ "${1:-}" == "--keep" && -n "${2:-}" ]]; then
    keep="$2"
  fi
  [[ "$keep" =~ ^[0-9]+$ && "$keep" -ge 1 ]] || err "--keep 必须为 >= 1 的整数"
  acquire_prune_lock
  [[ -d "$BACKUP_DIR" ]] || { log "备份目录不存在，无需清理"; return 0; }

  local files=()
  while IFS= read -r f; do
    [[ -n "$f" ]] && files+=("$f")
  done < <(ls -1t "$BACKUP_DIR"/*.tar.gz 2>/dev/null || true)

  local total=${#files[@]}
  if (( total <= keep )); then
    log "当前共 ${total} 份快照（<= 保留数 ${keep}），无需清理。"
    return 0
  fi

  local kept_count=0 f base
  for f in "${files[@]}"; do
    base=$(basename "$f")
    if is_protected_snapshot "$base"; then
      log "受保护快照（pending/last 引用），跳过清理: $base"
      kept_count=$(( kept_count + 1 ))
      continue
    fi
    if (( kept_count < keep )); then
      kept_count=$(( kept_count + 1 ))
      continue
    fi
    rm -f "$f" "${f}.sha256"
    log "已清理旧快照: $f"
  done
}

sub="${1:-}"
shift || true
case "$sub" in
  list)   cmd_list ;;
  verify) cmd_verify "$@" ;;
  prune)  cmd_prune "$@" ;;
  -h|--help|"") usage ;;
  *) err "未知子命令: $sub" ;;
esac
