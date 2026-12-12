#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Safe OpenWrt installer/upgrader for HomeNetwork-Toolkit IPKs.
# - Auto-resolves the latest published release tag by default (or accepts --version)
# - Detects router architecture via `opkg print-architecture`
# - Downloads release IPKs + sha256sums and verifies every checksum before install
# - Never passes --force-* flags to opkg
# Usage:
#   sh install-openwrt.sh [--version latest|v4.2.0] [--proxy URL] [--no-luci] [--with-access] [--dry-run]
set -eu

REPO="nbsean/HomeNetwork-Toolkit"
TAG="latest"
PROXY=""
WITH_LUCI=1
WITH_ACCESS=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: sh install-openwrt.sh [--version latest|vX.Y.Z] [--proxy URL] [--no-luci] [--with-access] [--dry-run]

Options:
  --version TAG   Release tag to install (default: latest)
  --proxy URL     Use proxy for GitHub requests (e.g. openclash or http://127.0.0.1:7893)
                  If omitted and direct GitHub fails, auto-retries via local OpenClash
  --no-luci       Skip luci-app-homenet
  --with-access   Also install optional homenet-access (auto-upgrade if already installed)
  --dry-run       Print resolved tag, architecture, URLs, and opkg command only
  -h, --help      Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "ERROR: --version requires a tag (e.g. latest or v4.2.0)" >&2; exit 2; }
      TAG="$2"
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

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/homenet-install.XXXXXX")"
chmod 700 "$TMPDIR"
CURL_CFG=""
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT INT TERM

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

if [ "$TAG" = "latest" ]; then
  resolve_latest_tag
fi

if ! printf "%s" "$TAG" | grep -Eq "^v[0-9]+[.][0-9]+[.][0-9]+$" || [ "$(printf "%s" "$TAG" | wc -l)" -ne 0 ]; then
  echo "ERROR: expected a stable vX.Y.Z tag" >&2; exit 2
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
if opkg status homenet-access 2>/dev/null | grep -q '^Status: .* installed$'; then
  WITH_ACCESS=1
fi
set -- "$PKG_CORE" "$PKG_WEB"
if [ "$WITH_LUCI" -eq 1 ]; then set -- "$@" "$PKG_LUCI"; fi
if [ "$WITH_ACCESS" -eq 1 ]; then set -- "$@" "$PKG_ACCESS"; fi
echo "Detected architecture : ${ARCH}"
echo "Release tag           : ${TAG}"
echo "Packages              : $*"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] Would download from ${BASE_URL}:"
  printf '  - %s\n' sha256sums "$@"
  printf '[dry-run] Would verify SHA-256 and run:\n  opkg install'
  printf ' ./%s' "$@"
  printf '\n'
  exit 0
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl is required to download release assets" >&2
  exit 1
fi
if ! command -v sha256sum >/dev/null 2>&1; then
  echo "ERROR: sha256sum is required to verify release assets" >&2
  exit 1
fi

download() {
  echo "Downloading $1 ..."
  if ! curl_github "${TMPDIR}/$1" -fsSL "${BASE_URL}/$1"; then
    echo "ERROR: failed to download $1 from ${BASE_URL}/$1" >&2
    proxy_hint
    exit 1
  fi
}

download "sha256sums"
# Require exactly one digest for each literal filename, before any install.
for pkg in "$@"; do
  if ! awk -v f="$pkg" 'length($1)==64 && $1 ~ /^[0-9a-f]+$/ && $0==$1 "  " f { print; n++ } END { exit n!=1 }' \
      "$TMPDIR/sha256sums" >> "$TMPDIR/selected.sha256"; then
    echo "ERROR: missing or duplicate checksum for $pkg" >&2
    exit 1
  fi
done
for pkg in "$@"; do download "$pkg"; done
echo "Verifying SHA-256 checksums ..."
(
  cd "$TMPDIR"
  sha256sum -c selected.sha256
  echo "Installing packages via opkg (no --force-* flags) ..."
  opkg install "$@"
)
port="$(uci -q get homenet_web.main.port 2>/dev/null || :)"
case "$port" in ''|*[!0-9]*|??????*) port=8090 ;; esac
if [ "$port" -lt 1024 ] || [ "$port" -gt 65535 ]; then port=8090; fi
if [ "$(uci -q get homenet_web.main.enabled 2>/dev/null || :)" = 0 ]; then
  echo "Done. The HomeNet console remains disabled."
else
  echo "Done. Open http://<router-LAN-IP>:${port}/ to access the HomeNet console."
fi
