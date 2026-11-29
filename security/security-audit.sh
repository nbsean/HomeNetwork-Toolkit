#!/usr/bin/env bash
# ==============================================================================
# 统一安全基线只读审计脚本（路由侧 + VPS 侧）
# ==============================================================================
set -Eeuo pipefail

OPENCLASH_DIR="${OPENCLASH_DIR:-/etc/openclash}"
SEC_DIR="${SEC_DIR:-$OPENCLASH_DIR/sec_providers}"
CERT_BASE_DIR="${CERT_BASE_DIR:-/etc/ssl/homenet}"

log()  { printf '[sec-audit] %s\n' "$*"; }
warn() { printf '[sec-audit][WARN] %s\n' "$*" >&2; }

issues=0

log "=== HomeNetwork-Toolkit 安全基线只读审计 ==="

# 1. OpenClash 隔离目录权限检查
if [[ -d "$SEC_DIR" ]]; then
  dmode=$(stat -c '%a' "$SEC_DIR" 2>/dev/null || stat -f '%Lp' "$SEC_DIR" 2>/dev/null || echo "unknown")
  if [[ "$dmode" != "700" ]]; then
    warn "$SEC_DIR 权限为 $dmode（要求 700）"
    issues=$(( issues + 1 ))
  else
    log "[PASS] $SEC_DIR 权限为 700"
  fi
  for f in "$SEC_DIR"/*; do
    [[ -f "$f" ]] || continue
    fmode=$(stat -c '%a' "$f" 2>/dev/null || stat -f '%Lp' "$f" 2>/dev/null || echo "unknown")
    if [[ "$fmode" != "600" && "$fmode" != "400" ]]; then
      warn "敏感文件权限过宽: $f ($fmode，要求 600)"
      issues=$(( issues + 1 ))
    fi
  done
else
  log "[INFO] 未检测到 $SEC_DIR（非路由器环境或尚未初始化）"
fi

# 2. TLS 证书私钥权限检查
if [[ -d "$CERT_BASE_DIR" ]]; then
  while IFS= read -r -d '' k; do
    km=$(stat -c '%a' "$k" 2>/dev/null || stat -f '%Lp' "$k" 2>/dev/null || echo "unknown")
    if [[ "$km" != "600" && "$km" != "400" ]]; then
      warn "TLS 私钥权限过宽: $k ($km)"
      issues=$(( issues + 1 ))
    fi
  done < <(find "$CERT_BASE_DIR" -type f -name '*key*.pem' -print0 2>/dev/null)
fi

# 3. SSH 加固检查（只读）
if [[ -r /etc/ssh/sshd_config ]]; then
  if grep -qiE '^[[:space:]]*PasswordAuthentication[[:space:]]+yes' /etc/ssh/sshd_config; then
    warn "SSH 允许密码登录（PasswordAuthentication yes），建议切换密钥登录"
    issues=$(( issues + 1 ))
  else
    log "[PASS] SSH 未显式开启 PasswordAuthentication yes"
  fi
fi

log "审计结束：发现 ${issues} 项安全告警。"
exit 0
