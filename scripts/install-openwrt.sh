#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Safe OpenWrt installer/upgrader for HomeNetwork-Toolkit IPKs.
# - Auto-resolves the latest published release tag by default (or accepts --version)
# - Detects router architecture via `opkg print-architecture`
# - Downloads release IPKs + sha256sums and verifies every checksum before install
# - Never passes --force-* flags to opkg
# Usage:
#   sh install-openwrt.sh [--version latest|v4.7.0] [--proxy URL] [--no-luci] [--with-access] [--protect DIR] [--previous DIR SHA256] [--resume DIR SHA256 [--forward SHA256]] [--dry-run]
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
recovery="not requested"

usage() {
  cat <<'EOF'
Usage: sh install-openwrt.sh [--version latest|vX.Y.Z] [--proxy URL] [--no-luci] [--with-access] [--protect DIR] [--previous DIR SHA256] [--resume DIR SHA256 [--forward SHA256]] [--dry-run]

Options:
  --version TAG   Release tag to install (default: latest)
  --proxy URL     Use proxy for GitHub requests (e.g. openclash or http://127.0.0.1:7893)
                  If omitted and direct GitHub fails, auto-retries via local OpenClash
  --no-luci       Skip luci-app-homenet
  --with-access   Also install optional homenet-access (auto-upgrade if already installed)
  --protect DIR   Keep verified old packages and private config under DIR before upgrade
  --previous DIR SHA256  Use local old packages with independently pinned sha256sums digest (requires --protect)
  --resume DIR SHA256  Resume the same protected upgrade using its original printed digest
  --forward SHA256  With --resume only, pin a strictly newer release manifest for repair
  --dry-run       Print resolved tag, architecture, URLs, and opkg command only
  -h, --help      Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "ERROR: --version requires a tag (e.g. latest or v4.7.0)" >&2; exit 2; }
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
    --previous)
      [ "$#" -ge 3 ] && [ -n "$2" ] && [ -z "$PREVIOUS" ] || exit 2
      PREVIOUS="$2"; PREVIOUS_SUM="$3"; shift 3 ;;
    --forward)
      [ "$#" -ge 2 ] && [ -z "$FORWARD" ] && [ -n "$2" ] || exit 2
      FORWARD="$2"; shift 2 ;;
    --resume)
      [ "$#" -ge 3 ] && [ -n "$2" ] && [ -z "$RESUME" ] || exit 2
      RESUME="$2"; PIN="$3"; shift 3 ;;
    --protect)
      [ "$#" -ge 2 ] && [ -n "$2" ] || exit 2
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
  [ -z "$PROTECT$PREVIOUS" ] && [ "$TAG" != latest ] || {
    echo 'ERROR: resume needs an explicit version and cannot replace a backup' >&2; exit 2
  }
  case "$RESUME" in /*) ;; *) exit 2;; esac
  case "$PIN" in *[!0-9a-f]*) exit 2;; esac
  [ "${#PIN}" -eq 64 ] || exit 2
fi
if [ -n "$PREVIOUS" ]; then
  [ -n "$PROTECT" ] && [ -d "$PREVIOUS" ] && [ ! -L "$PREVIOUS" ] || exit 2
  case "$PREVIOUS" in /*) ;; *) exit 2;; esac
  case "$PREVIOUS_SUM" in *[!0-9a-f]*) exit 2;; esac
  [ "${#PREVIOUS_SUM}" -eq 64 ] || exit 2
fi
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

# The normal path never removes packages, bypasses dependency checks or
# downgrades. Protected upgrades additionally keep a private recovery set.
resources() {
  available=$(awk '$1=="MemAvailable:"{print $2; exit}' /proc/meminfo)
  case "$available" in ''|*[!0-9]*) echo 'ERROR: memory status unavailable' >&2; return 1;; esac
  [ "$available" -ge 24576 ] || { echo 'ERROR: less than 24 MiB available memory' >&2; return 1; }
  mount=/
  [ ! -d /overlay ] || mount=/overlay
  free=$(df -k "$mount" | awk 'END {print $(NF-2)}')
  case "$free" in ''|*[!0-9]*) echo 'ERROR: flash status unavailable' >&2; return 1;; esac
  [ "$free" -ge "$1" ] || { echo "ERROR: need $1 KiB writable, $free KiB available" >&2; return 1; }
}
space_for_packages() {
  # Use the verified package metadata, never assume a fixed compression
  # ratio or credit files that may live on a read-only lower filesystem.
  required=2048
  for file do
    bytes=$(tar -xzOf "$TMPDIR/$file" ./control.tar.gz | tar -xzO ./control |
      awk '$1=="Installed-Size:"{print $2}')
    case "$bytes" in ''|*[!0-9]*|?????????*) echo "ERROR: invalid Installed-Size for $file" >&2; return 1;; esac
    required=$((required + (bytes + 1023) / 1024))
  done
  resources "$required"
}
# Derive the installed-file checks from the already verified IPK. Stream
# large executables rather than unpacking a second copy into router RAM.
payload_digests() {
  ipk="$TMPDIR/$1"
  tar -xzOf "$ipk" ./data.tar.gz | tar -tz > "$TMPDIR/members" || return 1
  : > "$ipk.check"
  : > "$ipk.links"
  while IFS= read -r member; do
    case "$member" in
      */|./etc/config/homenet_web) continue ;;
      ./usr/libexec/rpcd/homenet|./www/luci-static/resources/homenet-web)
        # LuCI links point outside its package. Check their destinations
        # separately, never hash the dereferenced backend or directory.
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
    # POSIX sh only reports the last pipeline exit code. Check the inner
    # tar separately so a missing member cannot look like an empty file.
    : > "$TMPDIR/read-ok"
    digest=$(tar -xzOf "$ipk" ./data.tar.gz |
      (tar -xzO "$member" && echo ok > "$TMPDIR/read-ok") | sha256sum) || return 1
    [ -s "$TMPDIR/read-ok" ] || return 1
    printf '%s  %s\n' "${digest%% *}" "${member#.}" >> "$ipk.check" || return 1
  done < "$TMPDIR/members"
  [ -s "$ipk.check" ]
}
check_payload() {
  while read -r link target; do
    [ -L "$link" ] && [ "$(readlink "$link")" = "$target" ] || return 1
  done < "$TMPDIR/$1.links"
  sha256sum -c "$TMPDIR/$1.check" >/dev/null 2>&1
}
preflight_versions() {
  for file do
    name=${file%%_*}
    old=$(opkg status "$name" | awk '$1=="Version:"{print $2;exit}')
    if [ -n "$old" ] && [ "$old" != "${VER}-1" ]; then
      opkg compare-versions "$old" '<' "${VER}-1" || {
        echo "ERROR: $name $old cannot be upgraded to ${VER}-1. No packages changed." >&2
        return 1
      }
    fi
    payload_digests "$file" || { echo "ERROR: invalid package contents for $name" >&2; return 1; }
    if [ "$old" = "${VER}-1" ] && ! check_payload "$file"; then
      echo "ERROR: $name $old has different installed files. Use a newer package revision. No packages changed." >&2
      return 1
    fi
  done
}
# A local recovery set is opt-in. Trust only an independently pinned
# manifest, then match package metadata, installed payload and lifecycle hooks.
check_previous() (
  cd "$recovery" || exit 1
  TMPDIR=$PWD
  tar -xzOf "$prior" ./control.tar.gz > control.tmp || exit 1
  tar -xzOf control.tmp ./control > fields.tmp || exit 1
  for field in "Package: $name" "Version: $old" "Architecture: $1"; do
    grep -Fxq "$field" fields.tmp || exit 1
  done
  tar -tzf control.tmp > hooks.tmp || exit 1
  for hook in preinst postinst prerm postrm; do
    installed="/usr/lib/opkg/info/$name.$hook"
    if grep -Fxq "./$hook" hooks.tmp; then
      [ -f "$installed" ] && [ ! -L "$installed" ] || exit 1
      tar -xzOf control.tmp "./$hook" > hook.tmp || exit 1
      cmp -s hook.tmp "$installed" || exit 1
    elif [ -e "$installed" ] || [ -L "$installed" ]; then exit 1; fi
  done
  payload_digests "$prior" && check_payload "$prior" || exit 1
  rm -f control.tmp fields.tmp hooks.tmp hook.tmp members read-ok "$prior.check" "$prior.links"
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
    [ -f "$PREVIOUS/sha256sums" ] && [ ! -L "$PREVIOUS/sha256sums" ] || return 1
    cp "$PREVIOUS/sha256sums" "$recovery/local.sha256" || return 1
    digest=$(sha256sum "$recovery/local.sha256") || return 1
    [ "${digest%% *}" = "$PREVIOUS_SUM" ] || { echo 'ERROR: local recovery manifest mismatch' >&2; return 1; }
  fi
  for pkg do
    name=${pkg%%_*}
    arch=${pkg#*_*_}
    old=$(opkg status "$name" | awk '$1=="Version:"{print $2;exit}')
    [ -n "$old" ] || continue
    printf '%s\n' "$old" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$' || { echo 'ERROR: unsupported installed version' >&2; return 1; }
    prior="${name}_${old}_${arch}"
    url="https://github.com/${REPO}/releases/download/v${old%-*}"
    sums="$recovery/v${old%-*}.sha256"
    if [ -n "$PREVIOUS" ]; then
      sums="$recovery/local.sha256"
    elif [ ! -s "$sums" ]; then curl_github "$sums" -fsSL "$url/sha256sums" || return 1; fi
    awk -v f="$prior" 'length($1)==64 && $1 ~ /^[0-9a-f]+$/ && $0==$1 "  " f {print;n++} END {exit n!=1}' "$sums" >> "$recovery/sha256sums" || return 1
    if [ -n "$PREVIOUS" ]; then
      [ -f "$PREVIOUS/$prior" ] && [ ! -L "$PREVIOUS/$prior" ] || return 1
      cp "$PREVIOUS/$prior" "$recovery/$prior" || return 1
      (cd "$recovery" && sha256sum -c sha256sums >/dev/null) || return 1
      check_previous "${arch%.ipk}" || { echo "ERROR: local recovery package does not match installed $name" >&2; return 1; }
    else
      curl_github "$recovery/$prior" -fsSL "$url/$prior" || return 1
    fi
  done
  [ -s "$recovery/sha256sums" ] || { echo 'ERROR: protected upgrade requires an existing installation' >&2; return 1; }
  (cd "$recovery" && sha256sum -c sha256sums) || return 1
  set --
  for f in etc/config/homenet_web etc/homenet/intent.json etc/homenet/secrets.yaml etc/homenet/access.json;do
    [ ! -L "/$f" ] || return 1
    if [ -f "/$f" ]; then set -- "$@" "$f"; fi
  done
  if [ "$#" -gt 0 ]; then
    (cd / && sha256sum "$@") >"$recovery/config.sha256" || return 1
    tar -czf "$recovery/config.tgz" -C / "$@" || return 1
    tar -tzf "$recovery/config.tgz" >/dev/null || return 1
    (cd / && sha256sum -c "$recovery/config.sha256") >/dev/null || return 1
  fi
  cat >"$recovery/RECOVER.txt" <<'EOF'
Keep this directory private. Never send config.tgz to another person.
To continue, repeat the original --version and package options using
--resume DIR PIN instead of --protect and --previous. Use only the digest
saved independently at the first run. Never derive a new PIN after a failure.
Resume requires the original downloads and unchanged settings.
If opkg reports the target version but files are damaged, do not force
reinstall. For a strictly newer trusted release only, use --version with
--forward SHA256 (independently verified digest of its complete sha256sums).
Keep the original recovery PIN and package options for this repair.
After an interruption, the phase file shows the last attempted step only.
If it is missing or incomplete, verify the recovery files before any repair.
A completed package check does not confirm external connectivity.
Use a trusted management channel. From this directory verify sha256sum -c sha256sums.
Check installed versions with opkg list-installed and compare with the verified
IPK names here. Check remaining storage and resolve any failed dependency first.
If the original packages are missing, install only their matching verified IPKs.
If a higher version is installed, stop and review the downgrade plan manually.
Compare config.sha256 from / before deciding whether settings need restoring.
Do not extract over live configuration or remove VPN interfaces automatically.
After recovery verify RPC, Web, routing, access isolation and original settings.
EOF
  (cd "$recovery" && if [ -f config.tgz ]; then sha256sum config.tgz config.sha256 >>sha256sums; fi
    cp "$TMPDIR/selected.sha256" target.sha256 &&
    sha256sum RECOVER.txt target.sha256 >>sha256sums &&
    sha256sum -c sha256sums >/dev/null) || return 1
  digest=$(sha256sum "$recovery/sha256sums") || return 1
  # Flush the complete recovery set before the first package write.
  sync || return 1
  echo "Resume SHA256: ${digest%% *}"
  echo 'Recovery set verified. Contains private configuration. Keep offline and do not share.'
}
# An independently saved digest anchors both package sets. Do not
# execute, source or extract any input from the recovery directory.
resume_previous() (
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
  while read -r sum file; do
    case "$file" in ''|*/*|*[!a-zA-Z0-9_.-]*) exit 1 ;; esac
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
  done <sha256sums
  sha256sum -c sha256sums >/dev/null || exit 1
  grep -q '  target[.]sha256$' sha256sums || exit 1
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
  if grep -q '  config[.]sha256$' sha256sums; then
    while read -r sum file; do [ ! -L "/$file" ] || exit 1; done <config.sha256
    (cd / && sha256sum -c "$recovery/config.sha256" >/dev/null) || exit 1
  elif [ -e config.sha256 ] || [ -L config.sha256 ]; then exit 1
  fi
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
  if [ -f "$recovery/config.sha256" ]; then
    (cd / && sha256sum -c "$recovery/config.sha256" >/dev/null) || return 1
  fi
  checking=package-versions
  for pkg do
    name=${pkg%%_*}
    opkg status "$name" | grep -Fqx "Version: ${VER}-1" || return 1
  done
  checking=rpc
  ok=$(ubus call homenet status '{}' 2>/dev/null | jsonfilter -e '@.homenet_version' 2>/dev/null) || return 1
  [ "$ok" = "${VER}-1" ] || return 1
  checking=access
  if [ -s /etc/homenet/access.json ]; then /usr/bin/homenet-access check >/dev/null 2>&1 || return 1; fi
  checking=web
  if [ "$(uci -q get homenet_web.main.enabled 2>/dev/null || :)" != 0 ];then
    addr=$(ubus call network.interface.lan status | jsonfilter -e '@["ipv4-address"][0].address') || return 1
    case "$addr" in ''|*[!0-9.]*) return 1;; esac
    curl -q -fs --noproxy '*' --max-time 4 -o "$TMPDIR/web.check" "http://$addr:$port/" || return 1
    cmp -s "$TMPDIR/web.check" /usr/share/homenet/www/index.html || return 1
  fi
}
resources 2048
command -v ubus >/dev/null && command -v jsonfilter >/dev/null || { echo "ERROR: missing ubus or jsonfilter" >&2;exit 1; }
download "sha256sums"
if [ -n "$FORWARD" ]; then
  manifest_digest=$(sha256sum "$TMPDIR/sha256sums")
  [ "${manifest_digest%% *}" = "$FORWARD" ] || {
    echo 'ERROR: forward release manifest mismatch. No packages changed.' >&2
    exit 1
  }
fi
# Require exactly one digest for each literal filename, before any install.
for pkg in "$@"; do
  if ! awk -v f="$pkg" 'length($1)==64 && $1 ~ /^[0-9a-f]+$/ && $0==$1 "  " f { print; n++ } END { exit n!=1 }' \
      "$TMPDIR/sha256sums" >> "$TMPDIR/selected.sha256"; then
    echo "ERROR: missing or duplicate checksum for $pkg" >&2
    exit 1
  fi
done
if [ -n "$RESUME" ]; then
  recovery="$RESUME"
  resume_previous || {
    echo "ERROR: recovery set, target or configuration mismatch. No packages changed." >&2
    exit 1
  }
fi
for pkg in "$@"; do download "$pkg"; done
echo "Verifying SHA-256 checksums ..."
(
  cd "$TMPDIR"
  sha256sum -c selected.sha256
)
space_for_packages "$@"
preflight_versions "$@"
(cd "$TMPDIR" && opkg --noaction install "$@")
install=1
if [ -n "$RESUME" ]; then
  # Recheck the config after the download, before any installation.
  if [ -f "$recovery/config.sha256" ]; then
    (cd / && sha256sum -c "$recovery/config.sha256" >/dev/null) || {
      echo "ERROR: live settings changed during download. No packages changed." >&2
      exit 1
    }
  fi
  # A phase marker alone cannot skip or authorize installation.
  install=0
  for pkg do
    name=${pkg%%_*}
    status=$(opkg status "$name") || { install=1; continue; }
    if ! printf '%s\n' "$status" | grep -Fqx "Version: ${VER}-1" ||
        ! printf '%s\n' "$status" | grep -q '^Status: .* installed$'; then
      install=1
    fi
  done
else
  record_previous "$@"
fi
resources "$required"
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
  check_payload "$pkg" || {
    echo "ERROR: installed files differ from $pkg. Recovery: $recovery" >&2
    exit 1
  }
done
port="$(uci -q get homenet_web.main.port 2>/dev/null || :)"
case "$port" in ''|*[!0-9]*|??????*) port=8090 ;; esac
if [ "$port" -lt 1024 ] || [ "$port" -gt 65535 ]; then port=8090; fi
retries=0
record_phase checking-services
until check_live "$@"; do
  retries=$((retries+1))
  if [ "$retries" -ge 5 ]; then
    echo "ERROR: post-install verification failed at $checking. Recovery: $recovery" >&2
    exit 1
  fi
  sleep 2
done
record_phase verified
echo 'Installed versions and running services verified.'
if [ "$(uci -q get homenet_web.main.enabled 2>/dev/null || :)" = 0 ]; then
  echo "Done. The HomeNet console remains disabled."
else
  echo "Done. Open http://<router-LAN-IP>:${port}/ to access the HomeNet console."
fi
