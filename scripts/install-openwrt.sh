#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Safe OpenWrt installer/upgrader for HomeNetwork-Toolkit IPKs.
# - Auto-resolves the latest published release tag by default (or accepts --version)
# - Detects router architecture via `opkg print-architecture`
# - Downloads release IPKs + sha256sums and verifies every checksum before install
# - Never passes --force-* flags to opkg
# Usage:
#   sh install-openwrt.sh [--version latest|v4.14.0] [--proxy URL | --offline DIR SHA256] [--no-luci] [--with-access] [--protect DIR [--previous DIR SHA256] [--prepare-only]] [--resume DIR SHA256 [--forward SHA256]] [--dry-run]
#   sh install-openwrt.sh --backup-only DIR [--previous DIR SHA256]
#   sh install-openwrt.sh --check-rollback DIR SHA256
set -eu

REPO="nbsean/HomeNetwork-Toolkit"
TAG="latest"
PROXY=""
WITH_LUCI=1
WITH_ACCESS=0
DRY_RUN=0
PROTECT=""
RESUME=""
PIN=""
FORWARD=""
PREVIOUS=""
PREVIOUS_SUM=""
BACKUP_ONLY=0
CHECK_ROLLBACK=0
PREPARE_ONLY=0
OFFLINE=""
OFFLINE_SUM=""
VERSION_SET=0
recovery="not requested"

usage() {
  cat <<'EOF'
Usage: sh install-openwrt.sh [--version latest|vX.Y.Z] [--proxy URL | --offline DIR SHA256] [--no-luci] [--with-access] [--protect DIR [--previous DIR SHA256] [--prepare-only]] [--resume DIR SHA256 [--forward SHA256]] [--dry-run]
       sh install-openwrt.sh --backup-only DIR [--previous DIR SHA256]
       sh install-openwrt.sh --check-rollback DIR SHA256
       sh install-openwrt.sh --check-only [--check-network]

Options:
  --version TAG   Release tag to install (default: latest)
  --proxy URL     Use proxy for GitHub requests (e.g. openclash or http://127.0.0.1:7893)
                  If omitted and direct GitHub fails, auto-retries via local OpenClash
  --no-luci       Skip luci-app-homenet
  --with-access   Also install optional homenet-access for Tailscale (auto-upgrade if already installed)
  --backup-only DIR  Back up installed components and settings without selecting a target
  --check-rollback DIR SHA256  Offline comparison with a pinned backup or recovery set. No restore
  --offline DIR SHA256  Stage local IPKs from a pinned manifest (explicit --version, dependencies installed)
  --protect DIR   Keep verified old packages and private config under DIR before upgrade
  --previous DIR SHA256  Use local old IPKs for --protect or --backup-only (required for offline backup)
  --prepare-only  Stop after protected preflight and backup, before the first package change
  --resume DIR SHA256  Resume the same protected upgrade using its original printed digest
  --forward SHA256  With --resume only, pin a strictly newer release manifest for repair
  --check-only    Report installed core/RPC, runtime and LAN Web without changing packages
  --check-network With --check-only, also test YouTube DNS and HTTPS via the active policy once
  --dry-run       Print resolved tag, architecture, URLs, and opkg command only
  -h, --help      Show this help message

Use absolute directories. Verify SHA256 of the complete sha256sums independently.
Keep private backups and the printed digests separately. Use a standalone backup
as --previous, never as --resume. Offline mode still checks local RPC and LAN Web.
EOF
}

# Same criterion for an idempotent resume, the final gate and local checks.
# opkg can already report the new version while post-installation is pending.
installed_version() {
  package_status=$(opkg status "$1" 2>/dev/null) || return 1
  parse_installed
}
parse_installed() {
  printf '%s\n' "$package_status" | awk '
    /^Version:/ {versions++; if ($0=="Version: " $2) version=$2}
    /^Status:/ {states++; ready=($0 ~ /^Status: .* installed$/)}
    END {if (versions!=1 || states!=1 || !ready || version=="") exit 1; print version}'
}

# Standalone diagnostics never enter tag resolution or the installer. Never
# echo RPC payloads, endpoint addresses, node names or transport errors.
read_status() {
  ubus call homenet status '{}' >"$TMPDIR/status" 2>/dev/null || return 1
  ok=$(jsonfilter -e '@.homenet_version' <"$TMPDIR/status" 2>/dev/null) || return 1
  [ -n "$ok" ]
}
check_web() {
  port="$(uci -q get homenet_web.main.port 2>/dev/null || :)"
  case "$port" in ''|*[!0-9]*|??????*) port=8090 ;; esac
  if [ "$port" -lt 1024 ] || [ "$port" -gt 65535 ]; then port=8090; fi
  web_result=disabled
  if [ "$(uci -q get homenet_web.main.enabled 2>/dev/null || :)" != 0 ];then
    addr=$(ubus call network.interface.lan status | jsonfilter -e '@["ipv4-address"][0].address') || return 1
    case "$addr" in ''|*[!0-9.]*) return 1;; esac
    curl -q -fs --noproxy '*' --max-time 4 -o "$TMPDIR/web.check" "http://$addr:$port/" || return 1
    cmp -s "$TMPDIR/web.check" /usr/share/homenet/www/index.html || return 1
    web_result=verified
  fi
}
read_runtime() {
  runtime=$(jsonfilter -e '@.runtime.state' <"$TMPDIR/status" 2>/dev/null || :)
  loaded=$(jsonfilter -e '@.config.loaded_state' <"$TMPDIR/status" 2>/dev/null || :)
  case "$runtime" in running|failed|stopped) ;; *) runtime=unknown ;; esac
  case "$loaded" in loaded|not_loaded) ;; *) loaded=unknown ;; esac
}
media_running() {
  [ -x /etc/init.d/homenet-media ] && /etc/init.d/homenet-media running >/dev/null 2>&1
}
# A protected resume must retain the obligations captured before opkg ran,
# even if its first attempt interrupted the services. No Internet requests.
capture_runtime() {
  if installed_version homenet >/dev/null; then
    if read_status; then
      read_runtime
      [ "$runtime" != running ] || need_core=1
      [ "$loaded" != loaded ] || [ "$runtime" = stopped ] || need_config=1
    else
      echo 'WARNING: prior runtime unavailable. Only confirmed services can be compared.' >&2
    fi
    if media_running; then need_media=1; fi
  fi
}
report_local() {
  read_runtime
  echo "Core: $runtime. Loaded configuration: $loaded. LAN Web: $web_result."
}
review() {
  ubus call homenet network_review "$1" >"$TMPDIR/review" 2>/dev/null &&
    [ "$(jsonfilter -e '@.ok' <"$TMPDIR/review" 2>/dev/null)" = true ] &&
    [ "$(jsonfilter -e "$2" <"$TMPDIR/review" 2>/dev/null)" = "$3" ]
}
check_only() {
  result=0
  version=$(installed_version homenet) || version=
  read_status || { echo 'RPC status unavailable. Network checks skipped.' >&2; return 1; }
  if [ "$version" = "$ok" ]; then echo 'Installed core and RPC version match.'
  else echo 'Installed core and RPC version mismatch.'; result=1; fi
  check_web || { web_result=failed; result=1; }
  report_local
  if [ "$runtime/$loaded" != running/loaded ]; then
    echo 'Active configuration not confirmed. Network checks skipped.'
    return 1
  fi
  if [ "$1" = --check-network ]; then
    if review '{"query":"www.youtube.com","dns_probe":true}' '@.dns.result' resolved; then
      echo 'DNS: resolved.'
    else echo 'DNS: not confirmed.'; result=1; fi
    if review '{"query":"service:youtube"}' '@.http' 204; then
      echo 'HTTPS via active policy: HTTP 204.'
    else echo 'HTTPS via active policy: not confirmed.'; result=1; fi
  else echo 'DNS and HTTPS: not requested.'; fi
  return "$result"
}

if [ "${1:-}" = --check-only ]; then
  [ "$#" = 1 ] || { [ "$#" = 2 ] && [ "$2" = --check-network ]; } || exit 2
  TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/homenet-check.XXXXXX")"
  trap 'rm -rf "$TMPDIR"' EXIT
  check_only "${2:-}"
  exit $?
fi

if [ "${1:-}" = --check-rollback ]; then
  [ "$#" = 3 ] && [ -n "$2" ] || exit 2
  CHECK_ROLLBACK=1
  RESUME="$2"; PIN="$3"
  shift 3
fi

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "ERROR: --version requires a tag (e.g. latest or v4.14.0)" >&2; exit 2; }
      TAG="$2"
      VERSION_SET=1
      shift 2
      ;;
    --proxy)
      [ "$#" -ge 2 ] || { echo "ERROR: --proxy requires a URL or 'openclash' (e.g. http://127.0.0.1:7893)" >&2; exit 2; }
      case "$2" in
        openclash|http://*|https://*|socks5://*|socks5h://*) PROXY="$2" ;;
        *) echo "ERROR: invalid --proxy value (expected openclash, http://, https://, socks5://, or socks5h://)" >&2; exit 2 ;;
      esac
      shift 2
      ;;
    --previous)
      [ "$#" -ge 3 ] && [ -n "$2" ] && [ -z "$PREVIOUS" ] || exit 2
      PREVIOUS="$2"; PREVIOUS_SUM="$3"; shift 3 ;;
    --forward)
      [ "$#" -ge 2 ] && [ -z "$FORWARD" ] && [ -n "$2" ] || exit 2
      FORWARD="$2"; shift 2 ;;
    --resume)
      [ "$#" -ge 3 ] && [ -n "$2" ] && [ -z "$RESUME" ] || exit 2
      RESUME="$2"; PIN="$3"; shift 3 ;;
    --offline)
      [ "$#" -ge 3 ] && [ -n "$2" ] && [ -z "$OFFLINE" ] || exit 2
      OFFLINE="$2"; OFFLINE_SUM="$3"; shift 3 ;;
    --prepare-only)
      PREPARE_ONLY=1; shift ;;
    --protect|--backup-only)
      [ "$#" -ge 2 ] && [ -n "$2" ] && [ -z "$PROTECT" ] || exit 2
      if [ "$1" = --backup-only ]; then BACKUP_ONLY=1; fi
      PROTECT="$2"; shift 2 ;;
    --with-access)
      WITH_ACCESS=1
      shift
      ;;
    --no-luci)
      WITH_LUCI=0
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -n "$FORWARD" ]; then
  case "$FORWARD" in *[!0-9a-f]*) exit 2;; esac
  [ -n "$RESUME" ] && [ "${#FORWARD}" = 64 ] || exit 2
fi
if [ -n "$RESUME" ]; then
  [ -z "$PROTECT$PREVIOUS" ] && { [ "$TAG" != latest ] || [ "$CHECK_ROLLBACK" = 1 ]; } || {
    echo 'ERROR: resume needs an explicit version and cannot replace a backup' >&2; exit 2
  }
  case "$RESUME" in /*) ;; *) exit 2;; esac
  case "$PIN" in *[!0-9a-f]*) exit 2;; esac
  [ "${#PIN}" -eq 64 ] || exit 2
fi
local_source() {
  case "$1" in /*) ;; *) return 1;; esac
  case "$2" in *[!0-9a-f]*) return 1;; esac
  [ "${#2}" -eq 64 ] && [ -d "$1" ] && [ ! -L "${1%/}" ]
}
if [ "$BACKUP_ONLY" = 1 ] && { [ "$VERSION_SET" = 1 ] || [ "$WITH_LUCI" = 0 ] ||
     [ "$WITH_ACCESS" = 1 ] || [ "$PREPARE_ONLY" = 1 ] || [ -n "$OFFLINE" ]; }; then
  echo 'ERROR: --backup-only selects installed components automatically. Omit target and package options.' >&2; exit 2
fi
if [ "$PREPARE_ONLY" = 1 ] && [ -z "$PROTECT" ]; then
  echo 'ERROR: --prepare-only requires --protect' >&2; exit 2
fi
if [ -n "$PREVIOUS" ]; then
  [ -n "$PROTECT" ] && local_source "$PREVIOUS" "$PREVIOUS_SUM" || exit 2
fi
if [ -n "$OFFLINE" ]; then
  [ -z "$PROXY" ] && [ "$TAG" != latest ] && local_source "$OFFLINE" "$OFFLINE_SUM" || {
    echo 'ERROR: --offline needs an absolute directory, manifest digest and explicit --version without --proxy' >&2; exit 2
  }
  if [ -n "$PROTECT" ] && [ -z "$PREVIOUS" ]; then
    echo 'ERROR: offline --protect also requires --previous DIR SHA256' >&2; exit 2
  fi
fi
TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/homenet-install.XXXXXX")"
chmod 700 "$TMPDIR"
CURL_CFG=""
gate_owned=0
cleanup() {
  if [ "$gate_owned" = 1 ]; then rmdir "$run_dir/upgrade.guard" || :; fi
  rm -rf "$TMPDIR"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

has_env_proxy() {
  [ -n "${https_proxy:-}${HTTPS_PROXY:-}${all_proxy:-}${ALL_PROXY:-}" ]
}

valid_port() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]
}

curl_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

write_proxy_cfg() {
  url="$1"
  user="${2:-}"
  pass="${3:-}"
  for value in "$url" "$user" "$pass"; do
    if [ "$value" != "$(printf '%s' "$value" | LC_ALL=C tr -d '\000-\037\177')" ]; then
      echo "ERROR: invalid control character in proxy settings" >&2
      return 1
    fi
  done
  CURL_CFG="${TMPDIR}/curl.cfg"
  (
    umask 077
    printf 'proxy = "%s"\n' "$(curl_escape "$url")" > "$CURL_CFG"
    if [ -n "$user" ] && [ -n "$pass" ]; then
      printf 'proxy-user = "%s:%s"\n' "$(curl_escape "$user")" "$(curl_escape "$pass")" >> "$CURL_CFG"
    fi
  )
}

setup_openclash_proxy() {
  command -v uci >/dev/null 2>&1 || return 1
  [ "$(uci -q get openclash.config.enable || true)" = "1" ] || return 1
  oc_url=""
  p="$(uci -q get openclash.config.mixed_port || true)"
  if valid_port "$p"; then
    oc_url="http://127.0.0.1:${p}"
  else
    p="$(uci -q get openclash.config.http_port || true)"
    if valid_port "$p"; then
      oc_url="http://127.0.0.1:${p}"
    else
      p="$(uci -q get openclash.config.socks_port || true)"
      if valid_port "$p"; then
        oc_url="socks5h://127.0.0.1:${p}"
      fi
    fi
  fi
  [ -n "$oc_url" ] || return 1
  oc_user=""
  oc_pass=""
  i=0
  while uci -q get "openclash.@authentication[${i}]" >/dev/null 2>&1; do
    if [ "$(uci -q get "openclash.@authentication[${i}].enabled" || true)" = "1" ]; then
      u="$(uci -q get "openclash.@authentication[${i}].username" || true)"
      pw="$(uci -q get "openclash.@authentication[${i}].password" || true)"
      if [ -n "$u" ] && [ -n "$pw" ]; then
        oc_user="$u"
        oc_pass="$pw"
        break
      fi
    fi
    i=$((i + 1))
  done
  PROXY="$oc_url"
  write_proxy_cfg "$oc_url" "$oc_user" "$oc_pass" || return 1
  return 0
}

if [ "$PROXY" = "openclash" ]; then
  if ! setup_openclash_proxy; then
    echo "ERROR: local OpenClash proxy is not enabled or has no valid port in UCI" >&2
    exit 1
  fi
elif [ -n "$PROXY" ]; then
  write_proxy_cfg "$PROXY"
fi

proxy_hint() {
  echo "Hint: if GitHub is unreachable directly from this router, retry with:" >&2
  echo "  sh install-openwrt.sh --proxy openclash                # local OpenClash (with UCI auth if set)" >&2
  echo "  sh install-openwrt.sh --proxy http://<LAN-proxy>:<port>" >&2
}

curl_github() {
  asset=$1
  shift
  set -- "$@" -o "$asset"
  if [ -n "$CURL_CFG" ]; then
    curl -K "$CURL_CFG" --retry 2 --connect-timeout 15 "$@"
    return $?
  fi
  if has_env_proxy; then
    curl --retry 2 --connect-timeout 15 "$@"
    return $?
  fi
  # The retry budget bounds when another attempt starts, not download time.
  # All callers use -o. Only the asset caller supplies a regular output file.
  if curl --retry 1 --retry-max-time 8 --connect-timeout 8 "$@"; then
    return 0
  else
    direct_rc=$?
  fi
  # A partially received asset is evidence the direct route worked. Retry
  # it once from byte zero before switching. Never resume across routes.
  retried=0
  case "$direct_rc" in
    18|28|56|92)
      if [ -f "$asset" ] && [ -s "$asset" ]; then
        retried=1
        echo "Direct download interrupted; retrying the file once from the start ..." >&2
        if curl --connect-timeout 8 "$@"; then
          return 0
        else
          direct_rc=$?
        fi
      fi
      ;;
  esac
  if setup_openclash_proxy; then
    echo "Direct GitHub connection failed; retrying via local OpenClash proxy (${PROXY}) ..." >&2
    curl -K "$CURL_CFG" --retry 2 --connect-timeout 15 "$@"
    return $?
  fi
  if [ "$retried" = 0 ] && [ "$direct_rc" = 28 ]; then
    curl --connect-timeout 8 "$@"
    return $?
  fi
  return "$direct_rc"
}

resolve_latest_tag() {
  if ! command -v curl >/dev/null 2>&1; then
    echo "ERROR: curl is required to resolve the latest release tag (or pass --version vX.Y.Z)" >&2
    exit 1
  fi
  hdr_file="$(mktemp "${TMPDIR:-/tmp}/homenet-hdr.XXXXXX")"
  if ! curl_github /dev/null -fsSI -D "$hdr_file" "https://github.com/${REPO}/releases/latest"; then
    rm -f "$hdr_file"
    echo "ERROR: failed to resolve latest release tag from GitHub redirect" >&2
    proxy_hint
    exit 1
  fi
  loc="$(tr -d '\r' < "$hdr_file" | awk 'tolower($1) == "location:" { print $2; exit }')"
  rm -f "$hdr_file"
  resolved="${loc##*/}"
  if [ -z "$resolved" ] || [ "$resolved" = "latest" ]; then
    echo "ERROR: failed to resolve latest release tag from GitHub redirect" >&2
    proxy_hint
    exit 1
  fi
  TAG="$resolved"
}

if [ "$BACKUP_ONLY$CHECK_ROLLBACK" = 00 ]; then
  if [ "$TAG" = "latest" ]; then resolve_latest_tag; fi
  if ! printf "%s" "$TAG" | grep -Eq "^v[0-9]+[.][0-9]+[.][0-9]+$" || [ "$(printf "%s" "$TAG" | wc -l)" -ne 0 ]; then
    echo "ERROR: expected a stable vX.Y.Z tag" >&2; exit 2
  fi
fi
VER="${TAG#v}"

detect_arch() {
  if ! command -v opkg >/dev/null 2>&1; then
    echo "ERROR: opkg not found; run this script on an OpenWrt router" >&2
    exit 1
  fi
  archs="$(opkg print-architecture 2>/dev/null | awk '$1 == "arch" { print $2 }')"
  # Pick the most specific supported architecture first.
  for cand in aarch64_cortex-a53_neon-vfpv4 aarch64_cortex-a53 aarch64_generic x86_64; do
    if printf '%s\n' "$archs" | grep -qx "$cand"; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  echo "ERROR: unsupported router architecture. Detected:" >&2
  printf '%s\n' "$archs" >&2
  echo "Supported: aarch64_cortex-a53, aarch64_cortex-a53_neon-vfpv4, aarch64_generic, x86_64" >&2
  exit 1
}

ARCH="$(detect_arch)"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
PKG_CORE="homenet_${VER}-1_${ARCH}.ipk"
PKG_WEB="homenet-web_${VER}-1_all.ipk"
PKG_LUCI="luci-app-homenet_${VER}-1_all.ipk"

PKG_ACCESS="homenet-access_${VER}-1_${ARCH}.ipk"
echo "Detected architecture : ${ARCH}"
if [ "$CHECK_ROLLBACK" = 1 ]; then
  echo 'Read-only rollback review. No download, restore or downgrade.'
elif [ "$BACKUP_ONLY" = 1 ]; then
  set -- homenet homenet-web luci-app-homenet homenet-access
  if [ "$DRY_RUN" = 1 ]; then echo '[dry-run] Would back up installed components and private configuration only.'; exit 0; fi
else
  if opkg status homenet-access 2>/dev/null | grep -q '^Status: .* installed$'; then
    WITH_ACCESS=1
  fi
  set -- "$PKG_CORE" "$PKG_WEB"
  if [ "$WITH_LUCI" -eq 1 ]; then set -- "$@" "$PKG_LUCI"; fi
  if [ "$WITH_ACCESS" -eq 1 ]; then set -- "$@" "$PKG_ACCESS"; fi
  echo "Release tag           : ${TAG}"
  echo "Packages              : $*"
fi
if [ "$DRY_RUN" -eq 1 ]; then
  if [ -n "$OFFLINE" ]; then echo '[dry-run] Would verify local assets:'
  else echo "[dry-run] Would download from ${BASE_URL}:"; fi
  printf '  - %s\n' sha256sums "$@"
  if [ "$PREPARE_ONLY" = 1 ]; then echo '[dry-run] Would preflight and back up only.'; exit 0; fi
  printf '[dry-run] Would verify SHA-256 and run:\n  opkg install'
  printf ' ./%s' "$@"
  printf '\n'
  exit 0
fi

if [ "$CHECK_ROLLBACK" = 0 ] && { [ "$BACKUP_ONLY" = 0 ] || [ -z "$PREVIOUS" ]; } && ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl is required for asset downloads or LAN Web verification" >&2
  exit 1
fi
if ! command -v sha256sum >/dev/null 2>&1; then
  echo "ERROR: sha256sum is required to verify release assets" >&2
  exit 1
fi

copy_local() {
  if [ ! -f "$1" ] || [ -L "$1" ]; then echo "ERROR: missing or unsafe local ${1##*/}" >&2; return 1; fi
  # Never install from a mutable source. Reserve memory before copying
  # into the private work area or a recovery directory on tmpfs.
  bytes=$(wc -c < "$1") || return 1
  resources 2048 "$bytes" || return 1
  cp "$1" "$2"
}
select_checksum() {
  # One canonical line for the literal filename. Never evaluate user-supplied paths.
  awk -v f="$1" 'length($1)==64 && $1 ~ /^[0-9a-f]+$/ && $0==$1 "  " f { print; n++ } END { exit n!=1 }' "$2" || {
    echo "ERROR: missing or duplicate checksum for $1" >&2; return 1
  }
}
stage_asset() {
  if [ -n "$OFFLINE" ]; then
    copy_local "$OFFLINE/$1" "$TMPDIR/$1"
    return
  fi
  echo "Downloading $1 ..."
  if ! curl_github "${TMPDIR}/$1" -fsSL "${BASE_URL}/$1"; then
    echo "ERROR: failed to download $1 from ${BASE_URL}/$1" >&2
    proxy_hint
    exit 1
  fi
}

# The normal path never removes packages, bypasses dependency checks or
# downgrades. Protected upgrades additionally keep a private recovery set.
check_memory() {
  available=$(awk '$1=="MemAvailable:"{print $2; exit}' /proc/meminfo)
  case "$available" in ''|*[!0-9]*) echo 'ERROR: memory status unavailable' >&2; return 1;; esac
  [ "$available" -ge 24576 ] || { echo 'ERROR: less than 24 MiB available memory' >&2; return 1; }
}
resources() {
  check_memory || return 1
  if [ "$#" -gt 1 ]; then
    case "$2" in ''|*[!0-9]*|??????????*) return 1;; esac
    [ "$available" -ge $((24576 + ($2 + 1023) / 1024)) ] || { echo 'ERROR: insufficient memory to stage local file' >&2; return 1; }
  fi
  mount=/
  [ ! -d /overlay ] || mount=/overlay
  free=$(df -k "$mount" | awk 'END {print $(NF-2)}')
  case "$free" in ''|*[!0-9]*) echo 'ERROR: flash status unavailable' >&2; return 1;; esac
  [ "$free" -ge "$1" ] || { echo "ERROR: need $1 KiB writable, $free KiB available" >&2; return 1; }
}
# Check the actual control fields, not just pinned filenames. Accept only
# dependency expressions used by the official IPKs. Never ask opkg to
# obtain a missing platform package in offline mode.
offline_control() {
  arch=${1#*_*_}
  for field in "Package: ${1%%_*}" "Version: $VER-1" "Architecture: ${arch%.ipk}"; do
    [ "$(grep "^${field%%:*}:" "$TMPDIR/control")" = "$field" ] || return 1
  done
  sed -n 's/^Depends:[[:space:]]*//p' "$TMPDIR/control" | tr ',' '\n' > "$TMPDIR/deps"
  while read -r dep constraint; do
    case "$dep" in
      homenet)
        # The core is always included. opkg checks its version constraint.
        [ -z "$constraint" ] || [ "$constraint" = '(>= 4.0.0)' ] || return 1 ;;
      ''|-*|*[!a-zA-Z0-9+_.-]*) return 1 ;;
      *)
        if [ -n "$constraint" ] || ! opkg status "$dep" | grep -q '^Status: .* installed$'; then
          echo "ERROR: offline install requires a compatible preinstalled $dep" >&2
          return 1
        fi ;;
    esac
  done < "$TMPDIR/deps"
}
space_for_packages() {
  # Use the verified package metadata, never assume a fixed compression
  # ratio or credit files that may live on a read-only lower filesystem.
  required=2048
  for file do
    check_memory || return 1
    tar -xzOf "$TMPDIR/$file" ./control.tar.gz > "$TMPDIR/$file.ctl" || return 1
    tar -xzOf "$TMPDIR/$file.ctl" ./control > "$TMPDIR/control" || return 1
    if [ -n "$OFFLINE" ]; then
      offline_control "$file" || { echo "ERROR: offline metadata or dependency mismatch for $file" >&2; return 1; }
    fi
    bytes=$(awk '$1=="Installed-Size:"{print $2}' "$TMPDIR/control")
    case "$bytes" in ''|*[!0-9]*|?????????*) echo "ERROR: invalid Installed-Size for $file" >&2; return 1;; esac
    required=$((required + (bytes + 1023) / 1024))
  done
  resources "$required"
}
# Read exactly one member from tar -O, never buffering the executable.
# fullblock handles short pipe reads. Unlike head -c on BusyBox, dd never
# consumes bytes belonging to the next member.
read_member() {
  blocks=$(($1 / 8192))
  tail_bytes=$(($1 % 8192))
  if [ "$blocks" -gt 0 ]; then
    dd iflag=fullblock bs=8192 count="$blocks" 2>/dev/null || return 1
  fi
  if [ "$tail_bytes" -gt 0 ]; then
    dd iflag=fullblock bs="$tail_bytes" count=1 2>/dev/null || return 1
  fi
}

# Read the ordered inventory separately from stdin. No package path is
# extracted to disk. Both modes share the path policy and per-file SHA256.
hash_members() {
  while read -r size member <&3; do
    case "$member" in
      */) continue ;;
      ./usr/libexec/rpcd/homenet|./www/luci-static/resources/homenet-web)
        case "$member" in
          ./usr/*) target=/usr/bin/homenet ;;
          *) target=/usr/share/homenet/www ;;
        esac
        printf '%s %s\n' "${member#.}" "$target" >> "$ipk.links" || return 1
        continue ;;
      *'/../'*|*[!A-Za-z0-9_./-]*) return 1 ;;
      ./usr/*|./etc/*|./www/*|./lib/*) ;;
      *) return 1 ;;
    esac
    : > "$TMPDIR/read-ok"
    if [ "$size" = - ]; then
      digest=$(tar -xzOf "$source_ipk" ./data.tar.gz |
        (tar -xzO "$member" && echo ok > "$TMPDIR/read-ok") | sha256sum) || return 1
    else
      digest=$( (read_member "$size" && echo ok > "$TMPDIR/read-ok") | sha256sum) || return 1
    fi
    [ -s "$TMPDIR/read-ok" ] || return 1
    if [ "$member" = ./etc/config/homenet_web ]; then
      # Mutable setting. Pin only the default of a fresh target Web install.
      [ "$1" = "$PKG_WEB" ] && [ -n "$PROTECT$RESUME" ] || continue
      printf '%s\n' "${digest%% *}" > "$TMPDIR/web-default.sha256" || return 1
      continue
    fi
    printf '%s  %s\n' "${digest%% *}" "${member#.}" >> "$ipk.check" || return 1
  done
  [ -s "$ipk.check" ] || return 1
  if [ "$#" = 2 ]; then
    # One trailing byte, emitted only after successful extraction. A short
    # final dd would consume this byte. Any extra data also fails the check.
    [ "$(wc -c)" -eq 1 ] || return 1
  fi
}

# Probe only a known local file. Some compact tar builds cannot print
# the ordered size and name fields even when dd supports full blocks.
stream_tar_supported() (
  cd "$TMPDIR" || exit 1
  printf x > stream-probe || exit 1
  tar -cf - ./stream-probe 2>/dev/null | LC_ALL=C tar -tvf - 2>/dev/null |
    awk 'NR==1 && /^-/ && NF==6 && $3=="1" && $6=="./stream-probe" {ok=1}
         END {exit !(NR==1 && ok)}'
)
payload_digests() {
  check_memory || return 1
  ipk="$TMPDIR/$1"
  source_ipk="${2:-$TMPDIR}/$1"
  : > "$ipk.check"
  : > "$ipk.links"
  # Recheck each package. Leave another 1 MiB beyond the 24 MiB floor for
  # extra short-lived pipeline processes, otherwise use the original reader.
  if [ "$available" -ge 25600 ] && dd iflag=fullblock bs=1 count=0 </dev/null 2>/dev/null && stream_tar_supported; then
    # Verified IPK. Two passes irrespective of the file count.
    tar -xzOf "$source_ipk" ./data.tar.gz | LC_ALL=C tar -tzv > "$TMPDIR/member-list" || return 1
    awk '
      /^d/ && NF==6 && $6 ~ /\/$/ {next}
      /^l/ && NF==8 && $7=="->" && (($6=="./usr/libexec/rpcd/homenet" && $8=="/usr/bin/homenet") || ($6=="./www/luci-static/resources/homenet-web" && $8=="/usr/share/homenet/www")) {print 0,$6;next}
      /^-/ && NF==6 && $3 ~ /^(0|[1-9][0-9]*)$/ && length($3)<=9 && $6 !~ /\/$/ && !seen[$6]++ {print $3,$6;next}
      {exit 1}' "$TMPDIR/member-list" > "$TMPDIR/members" || return 1
    : > "$ipk.outer"
    : > "$ipk.inner"
    (tar -xzOf "$source_ipk" ./data.tar.gz && echo ok > "$ipk.outer") |
      (tar -xzO && echo ok > "$ipk.inner" && printf x) | hash_members "$1" stream 3< "$TMPDIR/members" || return 1
    [ -s "$ipk.outer" ] && [ -s "$ipk.inner" ]
  else
    # Minimal BusyBox builds and low-memory devices retain the
    # individual-member path. A failed streaming check never falls back.
    tar -xzOf "$source_ipk" ./data.tar.gz | tar -tz > "$TMPDIR/member-list" || return 1
    sed 's/^/- /' "$TMPDIR/member-list" > "$TMPDIR/members" || return 1
    hash_members "$1" 3< "$TMPDIR/members"
  fi
}
check_payload() {
  while read -r link target; do
    [ -L "$link" ] && [ "$(readlink "$link")" = "$target" ] || return 1
  done < "$TMPDIR/$1.links"
  sha256sum -c "$TMPDIR/$1.check" >/dev/null 2>&1
}
check_hooks() (
  name=$1
  control=$2
  tar -tzf "$control" > "$TMPDIR/hooks.tmp" || exit 1
  for hook in preinst postinst prerm postrm; do
    installed="/usr/lib/opkg/info/$name.$hook"
    count=$(grep -Fxc "./$hook" "$TMPDIR/hooks.tmp" || :)
    if [ "$count" = 1 ]; then
      [ -f "$installed" ] && [ ! -L "$installed" ] || exit 1
      tar -xzOf "$control" "./$hook" > "$TMPDIR/hook.tmp" || exit 1
      cmp -s "$TMPDIR/hook.tmp" "$installed" || exit 1
    elif [ "$count" != 0 ] || [ -e "$installed" ] || [ -L "$installed" ]; then exit 1; fi
  done
)
check_target() {
  check_payload "$1" && check_hooks "${1%%_*}" "$TMPDIR/$1.ctl"
}
preflight_versions() {
  for file do
    name=${file%%_*}
    meta=$(opkg status "$name" 2>/dev/null) || {
      echo "ERROR: cannot read installed package state for $name. No packages changed." >&2; return 1
    }
    # Only an empty result means absent. A truncated status record must
    # never bypass the same-version file check or the downgrade check.
    old=$(printf '%s\n' "$meta" | awk '
      NF {present=1}
      /^Version:/ {n++; if ($0=="Version: " $2) v=$2}
      END {if (present && (n!=1 || v !~ /^[a-zA-Z0-9.+_~-]+$/)) exit 1; print v}') || {
      echo "ERROR: ambiguous installed version for $name. No packages changed." >&2; return 1
    }
    if [ "$name" = homenet-access ] && printf '%s\n' "$meta" | grep -Eq '^Depends:.*wireguard-tools'; then
      echo 'ERROR: previous access package uses a different interface. Review it separately. No packages changed.' >&2; return 1
    fi
    if [ -n "$old" ] && [ "$old" != "${VER}-1" ]; then
      opkg compare-versions "$old" '<' "${VER}-1" 2>/dev/null || {
        rc=$?
        echo "ERROR: $name version comparison failed ($old -> ${VER}-1, opkg rc=$rc). No packages changed." >&2
        return 1
      }
    fi
    payload_digests "$file" || { echo "ERROR: invalid package contents for $name" >&2; return 1; }
    if [ "$old" = "${VER}-1" ] && ! check_target "$file"; then
      echo "ERROR: $name $old has different installed files. Use a newer package revision. No packages changed." >&2
      return 1
    fi
  done
}
# A local recovery set is opt-in. Trust only an independently pinned
# manifest, then match package metadata, installed payload and lifecycle hooks.
check_previous() (
  # Keep transient metadata off the backup volume. Isolate it from the
  # target payload checks, even if both sets use identical filenames.
  mkdir -p "$TMPDIR/old" && cd "$TMPDIR/old" || exit 1
  TMPDIR=$PWD
  control=${2:-control.tmp}
  if [ "$#" = 1 ]; then
    check_memory || exit 1
    tar -xzOf "$recovery/$prior" ./control.tar.gz > "$control" || exit 1
    tar -xzOf "$control" ./control > fields.tmp || exit 1
    for field in "Package: $name" "Version: $old" "Architecture: $1"; do
      [ "$(grep "^${field%%:*}:" fields.tmp)" = "$field" ] || exit 1
    done
  fi
  check_hooks "$name" "$control" || exit 1
  payload_digests "$prior" "$recovery" && check_payload "$prior" || exit 1
)
# Only snapshot HomeNet settings, never the system VPN or its keys. An omitted
# entry (including an absent config.sha256) pins the absence of that file.
CONFIG_FILES='etc/config/homenet_web etc/homenet/intent.json etc/homenet/secrets.yaml'
cfg_dir=/etc/homenet
run_dir=/var/run/homenet
tx_dir=/root/openclash_backups

# Publish the gate first. New tasks check it after acquiring their flock.
# On older systems use the kernel's lock table if flock is unavailable.
idle_file() (
  [ ! -L "$1" ] || exit 1
  [ -e "$1" ] || exit 0
  [ -f "$1" ] || exit 1
  if command -v flock >/dev/null 2>&1; then
    exec 8<"$1"
    flock -n 8
  else
    inode=$(ls -di "$1" | awk '{print $1}')
    [ -n "$inode" ] && awk -v i="$inode" '$2=="FLOCK" && $6 ~ (":" i "$") {exit 1}' /proc/locks
  fi
)
upgrade_gate() {
  [ ! -L "$run_dir" ] || return 1
   if [ ! -d "$run_dir" ]; then mkdir -m 700 "$run_dir" || return 1; fi
   mkdir -m 700 "$run_dir/upgrade.guard" || return 1
  gate_owned=1
  idle_file "$run_dir/task.lock" && idle_file "$tx_dir/.homenet.lock" || return 1
  for item in "$tx_dir/pending" "$tx_dir/tx-state.json"; do
    [ ! -e "$item" ] && [ ! -L "$item" ] || return 1
  done
}

# An inactive installation needs no login. An already managed exit must
# retain its identity, forwarding plan and boot ownership across a resume.
# Persist only the opaque revision, never VPN preferences or login state.
access_state() {
  [ ! -e "$cfg_dir/ts-exit-pending" ] && [ ! -L "$cfg_dir/ts-exit-pending" ] || return 1
  if [ ! -e "$cfg_dir/ts-exit-boot" ] && [ ! -L "$cfg_dir/ts-exit-boot" ]; then echo inactive; return; fi
  [ "$WITH_ACCESS" = 1 ] && [ -f "$cfg_dir/ts-exit-boot" ] && [ ! -L "$cfg_dir/ts-exit-boot" ] || return 1
  printf '%s\n' '{"action":"status"}' | /usr/bin/homenet-access manage >"$TMPDIR/access-status" 2>/dev/null || return 1
  [ "$(jsonfilter -i "$TMPDIR/access-status" -e '@.guard')" = armed ] &&
    [ "$(jsonfilter -i "$TMPDIR/access-status" -e '@.advertised')" = true ] &&
    [ "$(jsonfilter -i "$TMPDIR/access-status" -e '@.state')" = running ] &&
    [ -z "$(jsonfilter -i "$TMPDIR/access-status" -e '@.reason')" ] &&
    [ -z "$(jsonfilter -i "$TMPDIR/access-status" -e '@.protection')" ] || return 1
  rev=$(jsonfilter -i "$TMPDIR/access-status" -e '@.revision') || return 1
  [ "${#rev}" = 64 ] || return 1
  case "$rev" in *[!a-f0-9]*) return 1 ;; esac
  echo "$rev"
}
check_access() {
  if [ "$WITH_ACCESS" = 1 ]; then
    command -v tailscale >/dev/null 2>&1 && opkg status tailscale 2>/dev/null | grep -q '^Status: .* installed$' || return 1
  fi
  actual_exit=$(access_state) && [ "$actual_exit" = "$need_exit" ]
}

# Keep the kernel lock local to the snapshot/check, never across network
# transfers, opkg or service restarts. Match intent.Lock and PairPending.
# Older OpenWrt builds may have flock(2) but no flock utility. Also fence
# reads like intent.ReadFence: refuse pending transactions or a replaced
# vault/lock even if the content hashes subsequently returned to normal.
cfg_mark() {
  [ ! -L "$cfg_dir" ] || return 1
  if [ ! -e "$cfg_dir" ]; then echo absent; return; fi
  [ -d "$cfg_dir" ] || return 1
  for marker in .cfg-txn .cfg-stage .cfg-done; do
    if [ -e "$cfg_dir/$marker" ] || [ -L "$cfg_dir/$marker" ]; then
      echo 'ERROR: unfinished configuration transaction. Complete recovery before retrying.' >&2
      return 1
    fi
  done
  set -- "$cfg_dir"
  for entry in "$cfg_dir/.cfg.lock" "$cfg_dir/secrets.yaml"; do
    [ ! -L "$entry" ] || return 1
    [ -e "$entry" ] || continue
    [ -f "$entry" ] || return 1
    set -- "$@" "$entry"
  done
  ls -di "$@"
}
with_config() (
  [ -n "$PROTECT$RESUME" ] || exit 0
  before=$(cfg_mark) || exit 1
  lock="$cfg_dir/.cfg.lock"
  if [ -f "$lock" ]; then
    if command -v flock >/dev/null 2>&1; then
      exec 9<"$lock"
      flock -n 9 || { echo 'ERROR: configuration busy. Retry after saving.' >&2; exit 1; }
    elif [ -r /proc/locks ]; then
      # A paused writer may not have reached its journal yet.
      inode=$(ls -di "$lock" | awk '{print $1}')
      [ -n "$inode" ] && awk -v i="$inode" '$2=="FLOCK" && $6 ~ (":" i "$") {exit 1}' /proc/locks ||
        { echo 'ERROR: configuration busy. Retry after saving.' >&2; exit 1; }
    fi
  fi
  "$@" || exit 1
  after=$(cfg_mark) && [ "$before" = "$after" ] || exit 1
)

# Compare archived bytes to the HomeNet whitelist without extracting
# over the router. A successful listing alone cannot prove a coherent tar.
verify_config_archive() (
  archive=$recovery/config.tgz
  manifest=$TMPDIR/original.sha256
  if [ ! -s "$manifest" ]; then
    [ ! -e "$archive" ] && [ ! -L "$archive" ] && [ ! -e "$recovery/config.sha256" ]
    exit $?
  fi
  [ -f "$archive" ] && [ ! -L "$archive" ] || exit 1
  tar -tzf "$archive" > "$TMPDIR/archive.files" || exit 1
  : > "$TMPDIR/config.files"
  while read -r expected f; do
    case " $CONFIG_FILES " in *" $f "*) ;; *) exit 1;; esac
    [ -n "$f" ] && [ "${#expected}" = 64 ] || exit 1
    printf '%s\n' "$f" >> "$TMPDIR/config.files" || exit 1
    : > "$TMPDIR/read-ok"
    actual=$( (tar -xzOf "$archive" "$f" && echo ok > "$TMPDIR/read-ok") | sha256sum) || exit 1
    [ -s "$TMPDIR/read-ok" ] && [ "${actual%% *}" = "$expected" ] || exit 1
  done < "$manifest"
  cmp -s "$TMPDIR/archive.files" "$TMPDIR/config.files"
)

check_config() (
  [ -n "$PROTECT$RESUME" ] || exit 0
  original=$TMPDIR/original.sha256
  stage=$1
  set --
  for f in $CONFIG_FILES; do
    [ ! -L "/$f" ] || exit 1
    [ -e "/$f" ] || continue
    [ -f "/$f" ] || exit 1
    if [ "$f" = etc/config/homenet_web ] && ! grep -q '  etc/config/homenet_web$' "$original"; then
      # Only opkg may legitimately introduce a new file. Require the
      # target version and its exact packaged default, never just a phase.
      [ "$stage" != snapshot ] || exit 1
      [ -n "$RESUME" ] || [ "$stage" = installed ] || exit 1
      if grep -Fq "  $PKG_WEB" "$recovery/sha256sums"; then exit 1; fi
      web_state=$(opkg status homenet-web) || exit 1
      printf '%s\n' "$web_state" | grep -Fqx "Version: ${VER}-1" || exit 1
      # Before downloading there is no verified target yet. Recheck below
      # after staging and before opkg can write anything.
      if [ "$stage" != early ]; then
        hash=$(sha256sum "/$f") || exit 1
        grep -Fqx "${hash%% *}" "$TMPDIR/web-default.sha256" || exit 1
      fi
      continue
    fi
    set -- "$@" "$f"
  done
  if [ "$#" -eq 0 ]; then [ ! -s "$original" ]; exit $?; fi
  (cd / && sha256sum "$@") > "$TMPDIR/live.sha256" || exit 1
  cmp -s "$original" "$TMPDIR/live.sha256"
)
snapshot_config() (
  set --
  for f in $CONFIG_FILES; do
    [ ! -L "/$f" ] || exit 1
    if [ -e "/$f" ]; then [ -f "/$f" ] || exit 1; set -- "$@" "$f"; fi
  done
  : > "$TMPDIR/original.sha256"
  if [ "$#" -gt 0 ]; then
    (cd / && sha256sum "$@") >"$TMPDIR/original.sha256" || exit 1
    cp "$TMPDIR/original.sha256" "$recovery/config.sha256" || exit 1
    tar -czf "$recovery/config.tgz" -C / "$@" || exit 1
  fi
  verify_config_archive && check_config snapshot
)
record_previous() {
  [ -n "$PROTECT" ] || return 0
  case "$PROTECT" in /*) ;; *) echo 'ERROR: recovery location must be absolute' >&2; return 1;; esac
  [ -d "$PROTECT" ] && [ ! -L "$PROTECT" ] || { echo 'ERROR: invalid recovery directory' >&2; return 1; }
  case "$(cd "$PROTECT" && pwd -P)" in
    /www|/www/*|/usr/share/homenet/www|/usr/share/homenet/www/*)
      echo 'ERROR: recovery directory must be outside web roots' >&2; return 1 ;;
  esac
  umask 077
  recovery=$(mktemp -d "$(cd "$PROTECT" && pwd -P)/homenet-recovery.XXXXXX")
  chmod 700 "$recovery"
  echo "Recovery directory: $recovery"
  if [ -n "$PREVIOUS" ]; then
    copy_local "$PREVIOUS/sha256sums" "$TMPDIR/local.sha256" || return 1
    digest=$(sha256sum "$TMPDIR/local.sha256") || return 1
    [ "${digest%% *}" = "$PREVIOUS_SUM" ] || { echo 'ERROR: local recovery manifest mismatch' >&2; return 1; }
  fi
  for pkg do
    name=${pkg%%_*}
    case "$name" in homenet|homenet-access) arch="$ARCH.ipk" ;; *) arch=all.ipk ;; esac
    status=$(opkg status "$name" 2>/dev/null || :)
    if [ "$BACKUP_ONLY" = 1 ] && ! printf '%s\n' "$status" | grep -q '^Status: .* installed$'; then continue; fi
    old=$(printf '%s\n' "$status" | awk '$1=="Version:"{print $2;exit}')
    if [ -z "$old" ] && [ "$BACKUP_ONLY" = 0 ]; then continue; fi
    printf '%s\n' "$old" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$' || { echo 'ERROR: unsupported installed version' >&2; return 1; }
    prior="${name}_${old}_${arch}"
    url="https://github.com/${REPO}/releases/download/v${old%-*}"
    sums="$TMPDIR/v${old%-*}.sha256"
    if [ -n "$PREVIOUS" ]; then
      sums="$TMPDIR/local.sha256"
    elif [ ! -s "$sums" ]; then curl_github "$sums" -fsSL "$url/sha256sums" || return 1; fi
    line=$(select_checksum "$prior" "$sums") || return 1
    printf '%s\n' "$line" >> "$recovery/sha256sums" || return 1
    if [ -n "$PREVIOUS" ]; then
      copy_local "$PREVIOUS/$prior" "$recovery/$prior" || return 1
    else
      curl_github "$recovery/$prior" -fsSL "$url/$prior" || return 1
    fi
    if [ -n "$PREVIOUS" ] || [ "$BACKUP_ONLY" = 1 ]; then
      # Check this IPK before inspecting it. The full set is checked below.
      digest=$(sha256sum "$recovery/$prior") || return 1
      [ "${digest%% *}" = "${line%% *}" ] || { echo "ERROR: corrupt recovery package $prior" >&2; return 1; }
      check_previous "${arch%.ipk}" || { echo "ERROR: recovery package does not match installed $name" >&2; return 1; }
    fi
  done
  [ -s "$recovery/sha256sums" ] || { echo 'ERROR: protected upgrade requires an existing installation' >&2; return 1; }
  (cd "$recovery" && sha256sum -c sha256sums) || return 1
  with_config snapshot_config || { echo 'ERROR: configuration snapshot not verified.' >&2; return 1; }
  if [ "$BACKUP_ONLY" = 1 ]; then
    cat >"$recovery/RECOVER.txt" <<'EOF'
Keep this directory private. Never send config.tgz to another person.
Standalone backup. No upgrade target was selected. Keep the original
Backup SHA256 separately for --previous DIR SHA256, not --resume.
EOF
  else
    cat >"$recovery/RECOVER.txt" <<'EOF'
Keep this directory private. Never send config.tgz to another person.
To continue, repeat the original --version and package options using
--resume DIR PIN instead of --protect, --previous and --prepare-only.
For an offline resume, also repeat --offline DIR SHA256. Use only the digest
saved independently at the first run. Never derive a new PIN after a failure.
Resume requires the original downloads and unchanged settings.
If opkg reports the target version but files are damaged, do not force
reinstall. For a strictly newer trusted release only, use --version with
--forward SHA256 (independently verified digest of its complete sha256sums).
Keep the original recovery PIN and package options for this repair.
After an interruption, the phase file shows the last attempted step only.
If it is missing or incomplete, verify the recovery files before any repair.
A completed package check does not confirm external connectivity.
EOF
  fi
  cat >>"$recovery/RECOVER.txt" <<'EOF'
Use a trusted management channel. From this directory verify sha256sum -c sha256sums.
For a read-only assessment use --check-rollback DIR SHA256 with the saved digest.
Check installed versions with opkg list-installed and compare with the verified
IPK names here. Check remaining storage and resolve any failed dependency first.
If the original packages are missing, install only their matching verified IPKs.
If a higher version is installed, stop and review the downgrade plan manually.
Compare config.sha256 from / before deciding whether settings need restoring.
Do not extract over live configuration or remove VPN interfaces automatically.
After recovery verify RPC, Web, routing, access isolation and original settings.
EOF
  (cd "$recovery" || exit 1
    set -- RECOVER.txt
    if [ -f config.tgz ]; then set -- "$@" config.tgz config.sha256; fi
    if [ "$BACKUP_ONLY" = 0 ]; then
      cp "$TMPDIR/selected.sha256" target.sha256 || exit 1
      printf 'Runtime before: %s%s%s\n' "$need_core" "$need_config" "$need_media" >> RECOVER.txt || exit 1
      printf 'Exit before: %s\n' "$need_exit" >> RECOVER.txt || exit 1
      set -- "$@" target.sha256
    fi
    sha256sum "$@" >>sha256sums &&
    sha256sum -c sha256sums >/dev/null) || return 1
  digest=$(sha256sum "$recovery/sha256sums") || return 1
  # Flush the complete recovery set before the first package write.
  sync || return 1
  if [ "$BACKUP_ONLY" = 1 ]; then echo "Backup SHA256: ${digest%% *}"
  else echo "Resume SHA256: ${digest%% *}"; fi
  echo 'Recovery set verified. Contains private configuration. Keep offline and do not share.'
}
# An independently saved digest anchors the files. Never execute, source
# or unpack recovery input into the live filesystem. Shared by both
# protected resume and the standalone read-only rollback assessment.
verify_previous() {
  [ -d "$recovery" ] && [ ! -L "$recovery" ] || exit 1
  cd "$recovery" || exit 1
  [ "$(pwd -P)" = "$RESUME" ] || exit 1
  case "$RESUME" in /www|/www/*|/usr/share/homenet/www|/usr/share/homenet/www/*) exit 1 ;; esac
  owner=$(id -u) || exit 1
  LC_ALL=C ls -ldn . | awk -v uid="$owner" 'NR==1 && $1=="drwx------" && $3==uid {ok=1} END{exit !ok}' || exit 1
  [ ! -d phase ] && [ ! -L phase ] || exit 1
  [ -f sha256sums ] && [ ! -L sha256sums ] || exit 1
  digest=$(sha256sum sha256sums) || exit 1
  [ "${digest%% *}" = "$PIN" ] || exit 1
  while read -r _ file; do
    case "$file" in ''|*/*|*[!a-zA-Z0-9_.-]*) exit 1 ;; esac
    [ -f "$file" ] && [ ! -L "$file" ] || { echo 'ERROR: missing or unsafe recovery file.' >&2; exit 1; }
  done <sha256sums
  sha256sum -c sha256sums >/dev/null || exit 1
  : > "$TMPDIR/original.sha256"
  if grep -q '  config[.]sha256$' sha256sums; then
    grep -q '  config[.]tgz$' sha256sums || exit 1
    cp config.sha256 "$TMPDIR/original.sha256" || exit 1
  elif [ -e config.sha256 ] || [ -L config.sha256 ]; then exit 1
  fi
  verify_config_archive || { echo 'ERROR: inconsistent configuration archive.' >&2; exit 1; }
}
resume_previous() (
  verify_previous
  grep -q '  target[.]sha256$' sha256sums || exit 1
  grep -q '  RECOVER[.]txt$' sha256sums || exit 1
  if grep -q '^Exit before:' RECOVER.txt; then
    awk '/^Exit before:/ {if (++n>1 || NF!=3 || ($3!="inactive" && (length($3)!=64 || $3 !~ /^[0-9a-f]+$/))) exit 1; print $3}' RECOVER.txt >"$TMPDIR/required.exit" || exit 1
  fi
  if grep -q '^Runtime before:' RECOVER.txt; then
    awk '/^Runtime before:/ {if (++n>1 || $0 !~ /^Runtime before: [01][01][01]$/) exit 1; print $3}' RECOVER.txt >"$TMPDIR/required.runtime" || exit 1
    [ -s "$TMPDIR/required.runtime" ] || exit 1
  fi
  if [ -z "$FORWARD" ]; then
    cmp -s target.sha256 "$TMPDIR/selected.sha256" || exit 1
  else
    # Same-version file drift remains a hard stop in preflight_versions.
    # Require a second trust anchor and exactly the original component set.
    prior=$(awk 'NR==1{split($2,f,"_");print f[2]}' target.sha256)
    opkg compare-versions "$prior" '<' "${VER}-1" || exit 1
    awk -F'  ' '{split($2,f,"_");print f[1],substr($2,length(f[1])+length(f[2])+3)}' target.sha256 > "$TMPDIR/old.set" || exit 1
    awk -F'  ' '{split($2,f,"_");print f[1],substr($2,length(f[1])+length(f[2])+3)}' "$TMPDIR/selected.sha256" > "$TMPDIR/new.set" || exit 1
    cmp -s "$TMPDIR/old.set" "$TMPDIR/new.set" || exit 1
  fi
  with_config check_config early
)
rollback_config() {
  # Only inspect field presence. Never print a value, execute an archived
  # binary, or claim to know every older parser's compatibility.
  intent=$cfg_dir/intent.json
  if [ -f "$intent" ] && [ ! -L "$intent" ]; then
    schema=$(jsonfilter -i "$intent" -e '@.schema_version' 2>/dev/null) || schema=
    if [ "$schema" != 1 ]; then
      echo 'ERROR: unable to confirm current configuration schema.' >&2
      return 1
    fi
    case "$old_core" in
      4.[0-7].*|[0-3].*)
        if jsonfilter -i "$intent" -e '@.exit_groups[*].fast_recovery' 2>/dev/null | grep -Eq '^(true|false)$'; then
          echo 'ERROR: older core cannot read exit_groups.fast_recovery. Keep the original configuration and credentials together.' >&2
          return 1
        fi ;;
    esac
    case "$old_core" in
      4.[0-4].*|[0-3].*)
        if jsonfilter -i "$intent" -e '@.exit_groups' >/dev/null 2>&1; then
          echo 'ERROR: older core cannot read exit_groups.' >&2
          return 1
        fi ;;
    esac
  fi
  check_config snapshot || {
    echo 'ERROR: live configuration or credentials differ. Save later edits separately and review the matched originals.' >&2
    return 1
  }
}
check_rollback() (
  verify_previous
  grep -q '  RECOVER[.]txt$' sha256sums || exit 1
  if [ -e "$cfg_dir/ts-exit-pending" ] || [ -L "$cfg_dir/ts-exit-pending" ]; then
    echo 'ERROR: complete the pending exit operation before rollback.' >&2
    exit 1
  fi
  old_core=
  mismatch=0
  release=
  seen=' '
  while read -r _ file; do
    case "$file" in
      RECOVER.txt|target.sha256|config.sha256|config.tgz) continue ;;
      homenet_*.ipk|homenet-access_*.ipk) arch="$ARCH" ;;
      homenet-web_*.ipk|luci-app-homenet_*.ipk) arch=all ;;
      *) exit 1 ;;
    esac
    name=${file%%_*}
    case "$seen" in *" $name "*) exit 1 ;; esac
    seen="$seen$name "
    old=${file#*_}
    old=${old%%_*}
    printf '%s\n' "$old" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$' || exit 1
    [ "$file" = "${name}_${old}_${arch}.ipk" ] || exit 1
    check_memory || exit 1
    tar -xzOf "$file" ./control.tar.gz > "$TMPDIR/pinned-control.tgz" || exit 1
    tar -xzOf "$TMPDIR/pinned-control.tgz" ./control > "$TMPDIR/control" || exit 1
    for field in "Package: $name" "Version: $old" "Architecture: $arch"; do
      [ "$(grep "^${field%%:*}:" "$TMPDIR/control")" = "$field" ] || exit 1
    done
    if [ "$name" = homenet ]; then old_core=$old; fi
    if [ "$name" = homenet-access ]; then
      if grep -Eq '^Depends:.*wireguard-tools' "$TMPDIR/control"; then
        echo 'ERROR: recovery set contains the previous access interface. Do not replace a managed Tailscale exit.' >&2
        exit 1
      fi
      if ! opkg status tailscale 2>/dev/null | grep -q '^Status: .* installed$' || ! command -v tailscale >/dev/null 2>&1; then
        echo 'ERROR: required Tailscale installation not confirmed.' >&2; exit 1
      fi
    fi
    if [ -z "$release" ]; then release=$old
    elif [ "$release" != "$old" ]; then
      echo "ERROR: $name belongs to a different recovery release." >&2
      mismatch=1
    fi
    current=$(installed_version "$name") || current=
    if [ "$current" = "$old" ]; then
      prior=$file
      if check_previous "$arch" "$TMPDIR/pinned-control.tgz" >/dev/null 2>&1; then state='same version and payload'
      else state='same version, installed files or hooks do not match'; mismatch=1; fi
    elif [ -z "$current" ]; then state='not installed or state unconfirmed'; mismatch=1
    else state='different version, manual field and dependency review required'; fi
    echo "$name $old ($arch): $state"
  done < sha256sums
  [ -n "$old_core" ] || { echo 'ERROR: recovery set lacks the core package.' >&2; exit 1; }
  for name in homenet homenet-web luci-app-homenet homenet-access; do
    case "$seen" in *" $name "*) continue ;; esac
    if ! package_status=$(opkg status "$name" 2>/dev/null); then
      echo "ERROR: $name installed state unconfirmed." >&2
    elif [ -z "$package_status" ]; then continue
    elif parse_installed >/dev/null; then
      echo "ERROR: $name installed but absent from recovery set." >&2
    else
      echo "ERROR: $name missing from recovery set and local status inconsistent." >&2
    fi
    mismatch=1
  done
  with_config rollback_config || exit 1
  [ "$mismatch" = 0 ] || exit 1
  echo 'Verified recovery files. Current settings match. Review dependencies and downgrade compatibility manually.'
)
# Advisory only. Never authorize a restore based on a progress marker.
record_phase() {
  [ -n "$PROTECT$RESUME" ] || return 0
  phase_tmp=$(mktemp "$recovery/.phase.XXXXXX") &&
    printf '%s\n' "$1" >"$phase_tmp" && mv -f "$phase_tmp" "$recovery/phase" || {
    echo "WARNING: cannot record upgrade progress. Recovery: $recovery" >&2
  }
}
check_live() {
  checking=configuration
  with_config check_config installed || return 1
  checking=package-versions
  for pkg do
    name=${pkg%%_*}
    [ "$(installed_version "$name")" = "${VER}-1" ] || return 1
  done
  checking=rpc
  read_status || return 1
  [ "$ok" = "${VER}-1" ] || return 1
  read_runtime
  checking=running-core
  [ "$need_core" = 0 ] || [ "$runtime" = running ] || return 1
  checking='loaded-configuration'
  [ "$need_config" = 0 ] || [ "$loaded" = loaded ] || return 1
  checking=homenet-media
  [ "$need_media" = 0 ] || media_running || return 1
  checking=access
  check_access || return 1
  checking=web
  check_web
}
resources 2048
if [ "$CHECK_ROLLBACK" = 1 ]; then
  recovery=$RESUME
  check_rollback || { echo 'ERROR: rollback review incomplete or unsafe. No changes made.' >&2; exit 1; }
  exit 0
fi
if [ "$BACKUP_ONLY" = 1 ]; then
  record_previous "$@"
  echo 'Backup completed. No packages changed.'
  exit 0
fi
command -v ubus >/dev/null && command -v jsonfilter >/dev/null || { echo "ERROR: missing ubus or jsonfilter" >&2;exit 1; }
stage_asset "sha256sums"
if [ -n "$OFFLINE$FORWARD" ]; then
  manifest_digest=$(sha256sum "$TMPDIR/sha256sums")
fi
if [ -n "$OFFLINE" ]; then
  [ "${manifest_digest%% *}" = "$OFFLINE_SUM" ] || {
    echo 'ERROR: offline release manifest mismatch. No packages changed.' >&2
    exit 1
  }
fi
if [ -n "$FORWARD" ]; then
  [ "${manifest_digest%% *}" = "$FORWARD" ] || {
    echo 'ERROR: forward release manifest mismatch. No packages changed.' >&2
    exit 1
  }
fi
# Require exactly one digest for each literal filename, before any install.
for pkg in "$@"; do
  select_checksum "$pkg" "$TMPDIR/sha256sums" >> "$TMPDIR/selected.sha256"
done
if [ -n "$RESUME" ]; then
  recovery="$RESUME"
  resume_previous || {
    echo "ERROR: recovery set, target or configuration mismatch. No packages changed." >&2
    exit 1
  }
fi
if [ "$WITH_ACCESS" = 1 ] && opkg status homenet-access 2>/dev/null | grep -Eq '^Depends:.*wireguard-tools'; then
  echo 'ERROR: previous access package uses a different interface. Review it separately. No packages changed.' >&2
  exit 1
fi
for pkg in "$@"; do stage_asset "$pkg"; done
echo "Verifying SHA-256 checksums ..."
(
  cd "$TMPDIR"
  sha256sum -c selected.sha256
)
space_for_packages "$@"
preflight_versions "$@"
need_exit=$(access_state) || { echo 'ERROR: finish the pending exit change or check boot protection. No packages changed.' >&2; exit 1; }
if [ -f "$TMPDIR/required.exit" ]; then need_exit=$(cat "$TMPDIR/required.exit"); fi
check_access || { echo 'ERROR: verify installed Tailscale and the original exit state. No packages changed.' >&2; exit 1; }
(cd "$TMPDIR" && opkg --noaction install "$@")
install=1
need_core=0 need_config=0 need_media=0
if [ -s "$TMPDIR/required.runtime" ]; then
  required_runtime=$(cat "$TMPDIR/required.runtime")
  case "$required_runtime" in 1??) need_core=1 ;; esac
  case "$required_runtime" in ?1?) need_config=1 ;; esac
  case "$required_runtime" in ??1) need_media=1 ;; esac
fi
capture_runtime
if [ -z "$RESUME" ]; then
  record_previous "$@"
fi
resources "$required"
if [ "$PREPARE_ONLY" = 1 ]; then
  record_phase prepared
  echo 'Prepared. No packages changed. Keep the recovery directory and Resume SHA256 separately.'
  exit 0
fi
if [ -n "$RESUME$OFFLINE" ]; then
  # A phase marker alone cannot skip or authorize installation.
  install=0
  for pkg do
    name=${pkg%%_*}
    [ "$(installed_version "$name")" = "${VER}-1" ] || install=1
  done
fi
upgrade_gate || { echo 'ERROR: upgrade, task or transaction busy. No packages changed.' >&2; exit 1; }
# Detect changes during download or preflight before any package write.
check_access || { echo 'ERROR: Tailscale dependency or exit state changed. No packages changed.' >&2; exit 1; }
with_config check_config ready || {
  echo "ERROR: live settings changed during upgrade preparation. No packages changed." >&2
  exit 1
}
if [ "$install" = 1 ]; then
  echo "Installing packages via opkg (no --force-* flags) ..."
  record_phase installing
  if ! (cd "$TMPDIR" && opkg install "$@"); then
    if [ -n "$PROTECT$RESUME" ]; then sync; fi
    echo "ERROR: installation failed. No forced downgrade. Recovery: $recovery" >&2
    exit 1
  fi
  if [ -n "$PROTECT$RESUME" ]; then sync; fi
else
  echo "Target packages already installed. Rechecking files and services."
fi
record_phase checking-files
for pkg do
  check_target "$pkg" || {
    echo "ERROR: installed files differ from $pkg. Recovery: $recovery" >&2
    exit 1
  }
done
retries=0
record_phase checking-services
until check_live "$@"; do
  retries=$((retries+1))
  if [ "$retries" -ge 5 ]; then
    case "$checking" in running-core|loaded-configuration|homenet-media)
      echo 'Packages verified. Previously active service not confirmed. Keep the recovery set.' >&2 ;;
    esac
    echo "ERROR: post-install verification failed at $checking. Recovery: $recovery" >&2
    exit 1
  fi
  sleep 2
done
record_phase verified
echo 'Installed versions and running services verified.'
report_local
echo 'DNS and HTTPS: not requested. Optional separate check: --check-only --check-network'
if [ "$(uci -q get homenet_web.main.enabled 2>/dev/null || :)" = 0 ]; then
  echo "Done. The HomeNet console remains disabled."
else
  echo "Done. Open http://<router-LAN-IP>:${port}/ to access the HomeNet console."
fi
