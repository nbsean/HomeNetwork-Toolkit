#!/usr/bin/env bash
# ==============================================================================
# 底层网络路径与故障诊断脚本（低内存串行执行）
# 检查项：默认路由、网卡 MTU、本地 DNS 配置、TCP 443 握手连通性（支持 --offline）
# ==============================================================================
set -Eeuo pipefail

OFFLINE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --offline) OFFLINE=1; shift ;;
    -h|--help)
      printf '用法: net-diag.sh [--offline]\n'
      exit 0 ;;
    *) printf '[net-diag][ERR] 未知参数: %s\n' "$1" >&2; exit 1 ;;
  esac
done

log() { printf '[net-diag] %s\n' "$*"; }

log "=== 底层网络与故障诊断 ==="
if command -v ip >/dev/null 2>&1; then
  log "[1/3] 默认路由与主要接口 MTU:"
  ip route show default 2>/dev/null | sed 's/^/  /' || true
  ip -o link show 2>/dev/null | awk '{print "  " $2 " " $4 " " $5}' | head -n 8 || true
else
  log "[1/3] 未安装 iproute2，跳过路由与 MTU 检查"
fi

log "[2/3] 本地 DNS 解析配置 (/etc/resolv.conf):"
if [[ -r /etc/resolv.conf ]]; then
  grep -E '^[[:space:]]*(nameserver|options)' /etc/resolv.conf | sed 's/^/  /' || true
fi

if [[ "$OFFLINE" == "1" ]]; then
  log "[3/3] 已启用 --offline，跳过外网 TCP 握手检测。"
  exit 0
fi

log "[3/3] 公共 HTTPS 443 TCP 握手连通性:"
if command -v python3 >/dev/null 2>&1; then
  python3 - <<'PY'
import socket, time
for host in ("www.baidu.com", "github.com"):
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, 443), timeout=4):
            ms = int((time.monotonic() - t0) * 1000)
            print(f"  [PASS] {host}:443 TCP 握手成功 ({ms} ms)")
    except OSError as exc:
        print(f"  [WARN] {host}:443 TCP 握手失败 ({type(exc).__name__})")
PY
fi
log "诊断完成。"
