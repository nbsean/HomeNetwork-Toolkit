#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Safe OpenWrt installer/upgrader for HomeNetwork-Toolkit IPKs.
# - Auto-resolves the latest published release tag by default (or accepts --version)
# - Detects router architecture via `opkg print-architecture`
# - Downloads release IPKs + sha256sums and verifies every checksum before install
# - Never passes --force-* flags to opkg
# Usage:
#   sh install-openwrt.sh [--version latest|v2.3.1] [--no-luci] [--dry-run]
set -eu

REPO="nbsean/HomeNetwork-Toolkit"
TAG="latest"
WITH_LUCI=1
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: sh install-openwrt.sh [--version latest|vX.Y.Z] [--no-luci] [--dry-run]

Options:
  --version TAG   Release tag to install (default: latest)
  --no-luci       Install homenet + homenet-web only (skip luci-app-homenet)
  --dry-run       Print resolved tag, architecture, URLs, and opkg command only
  -h, --help      Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "ERROR: --version requires a tag (e.g. latest or v2.3.1)" >&2; exit 2; }
      TAG="$2"
      shift 2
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

resolve_latest_tag() {
  if ! command -v curl >/dev/null 2>&1; then
    echo "ERROR: curl is required to resolve the latest release tag (or pass --version vX.Y.Z)" >&2
    exit 1
  fi
  loc="$(curl -fsSI --retry 2 --connect-timeout 15 "https://github.com/${REPO}/releases/latest" \
    | tr -d '\r' \
    | awk 'tolower($1) == "location:" { print $2; exit }')"
  resolved="${loc##*/}"
  if [ -z "$resolved" ] || [ "$resolved" = "latest" ]; then
    echo "ERROR: failed to resolve latest release tag from GitHub redirect" >&2
    exit 1
  fi
  printf '%s\n' "$resolved"
}

if [ "$TAG" = "latest" ]; then
  TAG="$(resolve_latest_tag)"
fi

case "$TAG" in
  v[0-9]*.[0-9]*.[0-9]*) VER="${TAG#v}" ;;
  *) echo "ERROR: invalid version tag '$TAG' (expected vX.Y.Z)" >&2; exit 2 ;;
esac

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

if [ "$WITH_LUCI" -eq 1 ]; then
  PKG_LIST="${PKG_CORE}, ${PKG_WEB}, ${PKG_LUCI}"
else
  PKG_LIST="${PKG_CORE}, ${PKG_WEB}"
fi

echo "Detected architecture : ${ARCH}"
echo "Release tag           : ${TAG}"
echo "Packages              : ${PKG_LIST}"

if [ "$DRY_RUN" -eq 1 ]; then
  echo ""
  echo "[dry-run] Would download from ${BASE_URL}:"
  echo "  - sha256sums"
  echo "  - ${PKG_CORE}"
  echo "  - ${PKG_WEB}"
  [ "$WITH_LUCI" -eq 1 ] && echo "  - ${PKG_LUCI}"
  echo "[dry-run] Would verify SHA-256 and run:"
  if [ "$WITH_LUCI" -eq 1 ]; then
    echo "  opkg install ./${PKG_CORE} ./${PKG_WEB} ./${PKG_LUCI}"
  else
    echo "  opkg install ./${PKG_CORE} ./${PKG_WEB}"
  fi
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

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/homenet-install.XXXXXX")"
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT INT TERM

download() {
  echo "Downloading $1 ..."
  curl -fsSL --retry 2 --connect-timeout 15 "${BASE_URL}/$1" -o "${TMPDIR}/$1"
}

download "sha256sums"
download "${PKG_CORE}"
download "${PKG_WEB}"
if [ "$WITH_LUCI" -eq 1 ]; then
  download "${PKG_LUCI}"
fi

echo "Verifying SHA-256 checksums ..."
(
  cd "$TMPDIR"
  if [ "$WITH_LUCI" -eq 1 ]; then
    grep -E "  (${PKG_CORE}|${PKG_WEB}|${PKG_LUCI})$" sha256sums > selected.sha256
    expected_count=3
  else
    grep -E "  (${PKG_CORE}|${PKG_WEB})$" sha256sums > selected.sha256
    expected_count=2
  fi
  actual_count="$(wc -l < selected.sha256 | tr -d ' ')"
  if [ "$actual_count" -ne "$expected_count" ]; then
    echo "ERROR: expected ${expected_count} checksum entries in sha256sums, found ${actual_count}" >&2
    exit 1
  fi
  sha256sum -c selected.sha256
)

echo "Installing packages via opkg (no --force-* flags) ..."
if [ "$WITH_LUCI" -eq 1 ]; then
  opkg install "${TMPDIR}/${PKG_CORE}" "${TMPDIR}/${PKG_WEB}" "${TMPDIR}/${PKG_LUCI}"
else
  opkg install "${TMPDIR}/${PKG_CORE}" "${TMPDIR}/${PKG_WEB}"
fi
echo "Done. Open http://<router-LAN-IP>:8090/ to access the HomeNet console."
