#!/usr/bin/env bash
# ==============================================================================
# TLS 自动证书管理脚本（ACME 签发 / 续期 / 零撕裂目录软链部署 / 外部定时器追平 / 到期监控）
# 特性：
#   - 保留 acme.sh、首次签发与 status 剩余天数巡检能力
#   - Certbot 续期/部署使用纯 Python 3 标准库实现：
#     * .current -> .pair-<ts>/ 单次原子目录软链切换（消除新证配旧钥撕裂窗口）
#     * openssl x509 -pubkey vs openssl pkey -pubout 钥证匹配 + -checkhost 域名校验
#     * SHA-256 指纹比对 + .renew-pending 标记追平外部 systemd timer 续期及重载失败重试
#     * --reload-cmd 仅接受独立 argv 列表直接 exec，防 shell 注入
# ==============================================================================
set -Eeuo pipefail
umask 077

CERT_BASE_DIR="${CERT_BASE_DIR:-/etc/ssl/homenet}"
CERTBOT_CONFIG_DIR="${CERTBOT_CONFIG_DIR:-/etc/letsencrypt}"
WARN_DAYS="${WARN_DAYS:-15}"
DRY_RUN=0

log()  { printf '[tls-mgr] %s\n' "$*"; }
warn() { printf '[tls-mgr][WARN] %s\n' "$*" >&2; }
err()  { printf '[tls-mgr][ERR] %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
用法: tls-cert-manager.sh <子命令> [参数]

子命令:
  status <DOMAIN>                      检查证书权限与剩余有效期（低于 15 天告警）
  issue <DOMAIN> [WEBROOT] [--dry-run] 通过 acme.sh / certbot 首次签发并隔离安装证书
  renew [DOMAIN] [选项]                续期并原子部署证书（支持 acme.sh 与 Certbot 零撕裂切换）
  reconcile <DOMAIN> [选项]            仅执行 Certbot 指纹追平与零撕裂部署（不主动调用 certbot renew）

renew / reconcile 选项:
  --cert-name <LINEAGE>                指定 Certbot lineage 名称（默认同 DOMAIN）
  --config-dir <DIR>                   指定 Certbot 配置目录（默认 /etc/letsencrypt）
  --deploy-hook                        作为 Certbot deploy hook 运行（读取 RENEWED_LINEAGE）
  --reload-cmd <EXE> [ARGS...]         放于参数末尾，以独立 argv 执行服务重载（无 shell 注入）
  --dry-run                            预演模式
  -h, --help                           显示帮助信息
EOF
}

validate_domain() {
  local d="${1:-}"
  [[ "$d" =~ ^[A-Za-z0-9.-]+$ && "$d" == *.* && "$d" != *".."* ]] || err "非法域名格式: $d"
}

cmd_status() {
  local domain="${1:-}"
  validate_domain "$domain"
  local cdir="$CERT_BASE_DIR/$domain"
  local cert="$cdir/fullchain.pem"
  local key="$cdir/privkey.pem"

  [[ -f "$cert" ]] || err "未找到证书文件: $cert"
  [[ -f "$key" ]] || err "未找到私钥文件: $key"

  local real_key
  real_key=$(readlink -f "$key" 2>/dev/null || echo "$key")
  local kmode
  kmode=$(stat -c '%a' "$real_key" 2>/dev/null || stat -f '%Lp' "$real_key" 2>/dev/null || echo "unknown")
  if [[ "$kmode" != "600" && "$kmode" != "400" ]]; then
    warn "私钥权限过宽（当前 $kmode），建议立即执行 chmod 600 \"$real_key\""
  else
    log "私钥权限正常: $kmode ($real_key)"
  fi

  command -v openssl >/dev/null 2>&1 || err "缺少 openssl，无法解析证书有效期"
  local end_str
  end_str=$(openssl x509 -enddate -noout -in "$cert" 2>/dev/null | cut -d= -f2 || true)
  [[ -n "$end_str" ]] || err "无法解析证书有效期: $cert"

  local days_left
  days_left=$(python3 - "$end_str" <<'PY'
import datetime, sys
dt = datetime.datetime.strptime(sys.argv[1].strip(), "%b %d %H:%M:%S %Y %Z")
now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
print((dt - now).days)
PY
)
  log "证书域名: $domain | 到期时间: $end_str | 剩余天数: ${days_left} 天"
  if (( days_left < WARN_DAYS )); then
    warn "证书剩余有效期不足 ${WARN_DAYS} 天，请尽快续期！"
    return 2
  fi
  return 0
}

cmd_issue() {
  local domain="${1:-}"
  local webroot="${2:-}"
  validate_domain "$domain"
  local cdir="$CERT_BASE_DIR/$domain"

  if [[ "$DRY_RUN" == "1" ]]; then
    log "[dry-run] 计划创建隔离目录 $cdir (700)"
    log "[dry-run] 计划调用 acme.sh / certbot 签发 $domain 证书并安装至 $cdir/fullchain.pem (644) 与 $cdir/privkey.pem (600)"
    return 0
  fi

  [[ ${EUID:-$(id -u)} -eq 0 ]] || err "签发并安装证书需要 root 权限"
  mkdir -p "$cdir"
  chmod 700 "$cdir"

  if command -v acme.sh >/dev/null 2>&1 || [[ -x /root/.acme.sh/acme.sh ]]; then
    local acme_bin
    acme_bin=$(command -v acme.sh 2>/dev/null || echo /root/.acme.sh/acme.sh)
    if [[ -n "$webroot" ]]; then
      "$acme_bin" --issue -d "$domain" -w "$webroot" --keylength ec-256
    else
      "$acme_bin" --issue -d "$domain" --standalone --keylength ec-256
    fi
    "$acme_bin" --install-cert -d "$domain" --ecc \
      --key-file "$cdir/privkey.pem" \
      --fullchain-file "$cdir/fullchain.pem"
    chmod 600 "$cdir/privkey.pem"
    chmod 644 "$cdir/fullchain.pem"
    log "已通过 acme.sh 完成签发与权限隔离安装: $cdir"
  elif command -v certbot >/dev/null 2>&1; then
    if [[ -n "$webroot" ]]; then
      certbot certonly --webroot -w "$webroot" -d "$domain" --non-interactive --agree-tos
    else
      certbot certonly --standalone -d "$domain" --non-interactive --agree-tos
    fi
    cp -f "$CERTBOT_CONFIG_DIR/live/$domain/fullchain.pem" "$cdir/fullchain.pem"
    cp -f "$CERTBOT_CONFIG_DIR/live/$domain/privkey.pem" "$cdir/privkey.pem"
    chmod 600 "$cdir/privkey.pem"
    chmod 644 "$cdir/fullchain.pem"
    log "已通过 certbot 完成签发与权限隔离安装: $cdir"
  else
    err "未检测到 acme.sh 或 certbot，请先安装其中之一"
  fi
}

run_certbot_reconcile() {
  local mode="$1" # renew | reconcile
  shift
  python3 - "$mode" "$CERT_BASE_DIR" "$CERTBOT_CONFIG_DIR" "$@" <<'PY'
import argparse
import contextlib
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

CERT = "fullchain.pem"
KEY = "privkey.pem"


@contextlib.contextmanager
def locked(directory: Path):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".tls.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def atomic_write(path: Path, data: bytes, mode: int = 0o600):
    fd, name = tempfile.mkstemp(dir=str(path.parent))
    os.close(fd)
    tmp = Path(name)
    try:
        tmp.write_bytes(data)
        tmp.chmod(mode)
        with tmp.open("rb") as fp:
            os.fsync(fp.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def atomic_symlink(target: str, dest: Path):
    with tempfile.TemporaryDirectory(dir=str(dest.parent)) as tmp:
        pending = Path(tmp) / "link"
        pending.symlink_to(target)
        os.replace(pending, dest)


def openssl_run(*args) -> bytes:
    proc = subprocess.run(["openssl", *args], capture_output=True, stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        raise ValueError(f"openssl 校验失败: {args[0]}")
    return proc.stdout


def verify_pair(folder: Path, domain: str):
    cert_pub = openssl_run("x509", "-in", str(folder / CERT), "-pubkey", "-noout")
    key_pub = openssl_run("pkey", "-in", str(folder / KEY), "-pubout")
    if cert_pub != key_pub:
        raise ValueError("证书与私钥公钥不匹配（拒绝部署）")
    host_out = openssl_run("x509", "-in", str(folder / CERT), "-noout", "-checkhost", domain)
    if b"does match certificate" not in host_out:
        raise ValueError(f"证书域名不匹配: {domain}")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stage_pair(source: Path, dest: Path, domain: str, key_mode: int) -> Path:
    ts = time.strftime("%Y%m%d%H%M%S")
    folder = Path(tempfile.mkdtemp(prefix=f".pair-{ts}-", dir=str(dest)))
    try:
        atomic_write(folder / CERT, (source / CERT).read_bytes(), 0o644)
        atomic_write(folder / KEY, (source / KEY).read_bytes(), key_mode)
        if os.geteuid() == 0:
            dst_st = dest.stat()
            os.chown(folder, dst_st.st_uid, dst_st.st_gid)
            for name in (CERT, KEY):
                if (dest / name).exists():
                    st = (dest / name).stat()
                    os.chown(folder / name, st.st_uid, st.st_gid)
        verify_pair(folder, domain)
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    return folder


def deploy_atomic(source: Path, dest: Path, domain: str, reload_cmd: list[str]):
    key_mode = 0o600
    if (dest / KEY).exists() and ((dest / KEY).stat().st_mode & 0o777) == 0o400:
        key_mode = 0o400

    verify_pair(source, domain)
    current = dest / ".current"

    # 若服务目录尚未迁移到 .current 目录软链结构，先无损迁移旧证书对
    if not current.is_symlink():
        if (dest / CERT).is_file() and (dest / KEY).is_file():
            old_pair = stage_pair(dest, dest, domain, key_mode)
            atomic_symlink(old_pair.name, current)
        else:
            init_pair = stage_pair(source, dest, domain, key_mode)
            atomic_symlink(init_pair.name, current)

    for name in (CERT, KEY):
        if not (dest / name).is_symlink() or os.readlink(dest / name) != f"{current.name}/{name}":
            atomic_symlink(f"{current.name}/{name}", dest / name)

    # 仅在源与目标指纹不同时创建新版本目录并单次原子切换 .current 软链
    if sha256_file(source / CERT) != sha256_file(dest / CERT) or sha256_file(source / KEY) != sha256_file(dest / KEY):
        new_pair = stage_pair(source, dest, domain, key_mode)
        atomic_symlink(new_pair.name, current)

    if reload_cmd:
        try:
            subprocess.run(reload_cmd, check=True)
        except (OSError, subprocess.CalledProcessError) as exc:
            raise ValueError("RELOAD_FAILED: 新证书对已原子落盘，服务重载失败待重试") from exc


def main():
    mode = sys.argv[1]
    default_base = sys.argv[2]
    default_cfg = sys.argv[3]

    p = argparse.ArgumentParser()
    p.add_argument("domain")
    p.add_argument("--cert-name")
    p.add_argument("--config-dir", type=Path, default=Path(default_cfg))
    p.add_argument("--base", type=Path, default=Path(default_base))
    p.add_argument("--deploy-hook", action="store_true")
    p.add_argument("--reload-cmd", nargs=argparse.REMAINDER, default=[])
    args = p.parse_args(sys.argv[4:])

    lineage = args.cert_name or args.domain
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", lineage):
        raise SystemExit("[tls-mgr][ERR] 非法 lineage 名称")
    if not re.fullmatch(r"(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+", args.domain):
        raise SystemExit("[tls-mgr][ERR] 非法域名")

    source = args.config_dir / "live" / lineage
    dest = args.base / args.domain

    if args.deploy_hook:
        renewed = os.getenv("RENEWED_LINEAGE", "")
        if not renewed or Path(renewed).resolve() != source.resolve():
            print("OTHER_LINEAGE_SKIPPED")
            return

    if not dest.is_dir():
        raise SystemExit(f"[tls-mgr][ERR] 服务证书目录不存在: {dest}")

    owner = f"{source.resolve()}|{dest.resolve()}"
    if args.deploy_hook and os.getenv("HOMENET_RENEW_OWNER") == owner:
        print("DEPLOYMENT_DEFERRED_TO_CALLER")
        return

    with locked(dest):
        pending = dest / ".renew-pending"
        if mode == "renew" and not args.deploy_hook:
            res = subprocess.run(
                ["certbot", "renew", "--cert-name", lineage, "--config-dir", str(args.config_dir), "--non-interactive"],
                env=dict(os.environ, HOMENET_RENEW_OWNER=owner),
            )
            if res.returncode != 0:
                raise SystemExit("[tls-mgr][ERR] CERTBOT_RENEW_FAILED")

        wanted = sha256_file(source / CERT)
        installed = sha256_file(dest / CERT) if (dest / CERT).exists() else ""

        if wanted == installed and (not pending.exists() or pending.read_text(encoding="utf-8").strip() == installed):
            pending.unlink(missing_ok=True)
            print("NOT_RENEWED")
            return

        if wanted != installed:
            atomic_write(pending, installed.encode("utf-8"), 0o600)

        try:
            deploy_atomic(source, dest, args.domain, args.reload_cmd)
        except ValueError as exc:
            raise SystemExit(f"[tls-mgr][ERR] {exc}")

        pending.unlink(missing_ok=True)
        print("RENEWED_DEPLOYED_RELOADED")


main()
PY
}

cmd_renew() {
  if [[ "$DRY_RUN" == "1" ]]; then
    log "[dry-run] 计划触发 ACME 证书续期并执行零撕裂目录软链部署与服务重载校验"
    return 0
  fi

  # 若指定了域名且使用 Certbot 路径（或显式传入 --reload-cmd / --deploy-hook / --config-dir），走零撕裂原子部署
  local has_certbot_opts=0 a
  for a in "$@"; do
    case "$a" in
      --reload-cmd|--deploy-hook|--config-dir|--cert-name) has_certbot_opts=1 ;;
    esac
  done

  if [[ "$has_certbot_opts" == "1" ]]; then
    run_certbot_reconcile renew "$@"
    return $?
  fi

  local domain="${1:-}"
  [[ ${EUID:-$(id -u)} -eq 0 ]] || err "续期证书需要 root 权限"
  if command -v acme.sh >/dev/null 2>&1 || [[ -x /root/.acme.sh/acme.sh ]]; then
    local acme_bin
    acme_bin=$(command -v acme.sh 2>/dev/null || echo /root/.acme.sh/acme.sh)
    if [[ -n "$domain" ]]; then
      validate_domain "$domain"
      "$acme_bin" --renew -d "$domain" --ecc
    else
      "$acme_bin" --cron
    fi
  elif command -v certbot >/dev/null 2>&1; then
    if [[ -n "$domain" ]]; then
      run_certbot_reconcile renew "$domain"
    else
      certbot renew --non-interactive
    fi
  else
    err "未检测到 acme.sh 或 certbot"
  fi
  log "证书续期执行完毕。"
}

sub="${1:-}"
shift || true

# 仅对非 --reload-cmd 之后的片段检查 --dry-run
if [[ "$sub" != "reconcile" && "$sub" != "renew" ]]; then
  CLEAN=()
  for a in "$@"; do
    if [[ "$a" == "--dry-run" ]]; then DRY_RUN=1; else CLEAN+=("$a"); fi
  done
  set -- "${CLEAN[@]}"
else
  for a in "$@"; do
    [[ "$a" == "--reload-cmd" ]] && break
    [[ "$a" == "--dry-run" ]] && DRY_RUN=1
  done
fi

case "$sub" in
  status)    cmd_status "${1:-}" ;;
  issue)     cmd_issue "${1:-}" "${2:-}" ;;
  renew)     cmd_renew "$@" ;;
  reconcile) run_certbot_reconcile reconcile "$@" ;;
  -h|--help|"") usage ;;
  *) err "未知子命令: $sub" ;;
esac
