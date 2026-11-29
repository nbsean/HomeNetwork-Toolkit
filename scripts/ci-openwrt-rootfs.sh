#!/usr/bin/env bash
# CI helper for the OpenWrt rootfs workflows (PR-G4, blueprint part 2 C4-c):
# fetch a version-pinned OpenWrt 23.05.5 x86_64 rootfs and run a
# signature-checked `opkg update` against a mirror with official fallback.
#
#   ci-openwrt-rootfs.sh fetch <dir>        rootfs into <dir> (ghcr -> official -> mirror)
#   ci-openwrt-rootfs.sh opkg-update <dir>  feeds: mirror first, official fallback
#
# Trust rules (never relaxed):
# - ghcr image is pulled by immutable digest only; the tarballs must match the
#   pinned sha256 below. A hash/digest mismatch fails at once: no retry, no
#   fallback to another source.
# - /etc/openwrt_release must say 23.05.5 / x86/64 / x86_64.
# - opkg keeps `option check_signature`; Packages.sig is verified by opkg with
#   the usign keys shipped inside the rootfs (/etc/opkg/keys). Any
#   "Signature check failed" fails at once (opkg itself still exits 0 then).
#   No key is ever taken from a mirror.
# - Only network errors, timeouts and HTTP 5xx are retried.
set -euo pipefail

OPENWRT_VERSION=23.05.5
# ghcr.io/openwrt/rootfs:x86_64-23.05.5 (same index as x86-64-23.05.5 and
# x86_64-v23.05.5), RepoDigest from `docker pull` + `docker image inspect` on
# an ubuntu-24.04 GitHub runner, 2026-11-29; linux/amd64
# image id sha256:171c2b44b967c7fc114804a05ad0b2aa1c80613bdc40a4053efa2fd8f112e331.
GHCR_IMAGE=ghcr.io/openwrt/rootfs@sha256:a44cce5d8f3619e30b0b7cf74e236d4e62cb3bf118953f57e044dc684d7cfc36
# sha256 of openwrt-23.05.5-x86-64-rootfs.tar.gz from the official
# releases/23.05.5/targets/x86/64/sha256sums, whose sha256sums.asc verified
# GOODSIG with the OpenWrt build key 54CC 7430 7A2C 6DC9 CE61 8269 CD84 BCED
# 6264 71F1 (signing subkey 6D92 78A3 3A9A B314 6262 DCEC F935 25A8 8B69 9029,
# fingerprint as published on openwrt.org/docs/guide-user/security/signatures)
# and whose sha256sums.sig verified with the official usign key
# b5043e70f9a75cde; the mirror copy of sha256sums is byte-identical
# (2026-11-29).
ROOTFS_SHA256=383311300e1fd796f5a39bf09ad87bcedec61a7f09263f79cd1352757a3573a9
ROOTFS_PATH="releases/${OPENWRT_VERSION}/targets/x86/64/openwrt-${OPENWRT_VERSION}-x86-64-rootfs.tar.gz"
OFFICIAL=https://downloads.openwrt.org
MIRROR=https://mirrors.cicku.me/openwrt

summary() {
  echo "$*"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "- $*" >> "$GITHUB_STEP_SUMMARY"; fi
}
die() { echo "FATAL: $*" >&2; summary "FATAL: $*"; exit 1; }
now() { date +%s; }

# ---- rootfs -----------------------------------------------------------------

from_ghcr() {
  local dir="$1" i rc out t0
  command -v docker >/dev/null 2>&1 || return 1
  for i in 1 2 3; do
    t0=$(now); rc=0
    out=$(timeout 180 docker pull --platform linux/amd64 "$GHCR_IMAGE" 2>&1) || rc=$?
    echo "$out"
    if [ "$rc" -eq 0 ]; then
      summary "rootfs source: ghcr $GHCR_IMAGE (pull ${i}/3 ok in $(( $(now) - t0 )) s)"
      break
    fi
    if printf '%s\n' "$out" | grep -Eiq 'verif|digest mismatch|unexpected digest|invalid checksum'; then
      die "ghcr content verification failed for $GHCR_IMAGE (no retry)"
    fi
    echo "ghcr pull attempt $i/3 failed (rc=$rc, $(( $(now) - t0 )) s)"
    if [ "$rc" -ne 124 ] && ! printf '%s\n' "$out" | grep -Eiq 'timeout|timed out|connection (reset|refused)|i/o timeout|TLS handshake|EOF|5[0-9][0-9] |Service Unavailable|Bad Gateway|Internal Server Error|toomanyrequests'; then
      echo "ghcr error is not a network/timeout/5xx failure: no retry, falling back"
      return 1
    fi
    [ "$i" -lt 3 ] && sleep 10
  done
  [ "$rc" -eq 0 ] || return 1
  [ "$(docker image inspect "$GHCR_IMAGE" --format '{{.Os}}/{{.Architecture}}')" = "linux/amd64" ] \
    || die "ghcr image is not linux/amd64"
  export_image "$dir"
}

# export_image <dir>: same directory tree as the release tarball. docker
# create + docker export would add the container init layer (empty
# /etc/hosts, /etc/hostname, /etc/resolv.conf, .dockerenv, /dev/console), so
# the image's single filesystem layer is unpacked from `docker save` instead.
# Called under `if !` (bash ignores -e there), so every step dies explicitly.
export_image() {
  local dir="$1" w layers
  w=$(mktemp -d)
  docker save "$GHCR_IMAGE" | tar -x -C "$w" || die "docker save of $GHCR_IMAGE failed"
  layers=$(python3 -c 'import json,sys; m=json.load(open(sys.argv[1])); print("\n".join(m[0]["Layers"]))' "$w/manifest.json")
  [ "$(printf '%s\n' "$layers" | grep -c .)" -eq 1 ] || die "ghcr image does not have exactly one layer"
  sudo mkdir -p "$dir" || die "cannot create $dir"
  sudo tar -x -f "$w/$layers" -C "$dir" || die "cannot unpack the ghcr image layer"
  rm -rf "$w"
  # The image layer additionally carries the release checksum files at "/"
  # (not part of the rootfs tarball); remove exactly these four.
  sudo rm -f "$dir/sha256sums" "$dir/sha256sums.asc" "$dir/sha256sums.sig" "$dir/sha256sums_min"
}

# curl_fetch <url> <out>: 0 ok; 1 retryable (network/timeout/5xx); 2 other HTTP.
curl_fetch() {
  local url="$1" out="$2" code rc=0
  code=$(curl -sS -L --connect-timeout 20 --max-time 180 --speed-limit 51200 --speed-time 30 \
    -o "$out" -w '%{http_code}' "$url") || rc=$?
  echo "curl $url rc=$rc http=$code"
  if [ "$rc" -eq 0 ] && [ "$code" = "200" ]; then return 0; fi
  case "$code" in 5??|000) return 1 ;; esac
  [ "$rc" -ne 0 ] && [ "$code" = "200" ] && return 1
  return 2
}

from_tarball() {
  local dir="$1" base="$2" label="$3" i rc t0 sum
  local tgz=/tmp/openwrt-rootfs.tar.gz
  for i in 1 2 3; do
    t0=$(now); rc=0
    curl_fetch "$base/$ROOTFS_PATH" "$tgz" || rc=$?
    [ "$rc" -eq 0 ] && break
    echo "$label rootfs attempt $i/3 failed ($(( $(now) - t0 )) s)"
    [ "$rc" -eq 2 ] && return 1
    [ "$i" -lt 3 ] && sleep 10
  done
  [ "$rc" -eq 0 ] || return 1
  sum=$(sha256sum "$tgz" | awk '{print $1}')
  [ "$sum" = "$ROOTFS_SHA256" ] || die "$label rootfs sha256 $sum != pinned $ROOTFS_SHA256 (no retry)"
  summary "rootfs source: $label $base (download ${i}/3 ok in $(( $(now) - t0 )) s, sha256 $sum)"
  sudo mkdir -p "$dir"
  sudo tar -xzf "$tgz" -C "$dir" || die "cannot unpack the $label rootfs tarball"
}

check_release() {
  local f="$1/etc/openwrt_release"
  [ -f "$f" ] || die "missing /etc/openwrt_release"
  cat "$f"
  grep -qx "DISTRIB_RELEASE='${OPENWRT_VERSION}'" "$f" || die "rootfs is not OpenWrt ${OPENWRT_VERSION}"
  grep -qx "DISTRIB_TARGET='x86/64'" "$f" || die "rootfs target is not x86/64"
  grep -qx "DISTRIB_ARCH='x86_64'" "$f" || die "rootfs arch is not x86_64"
  summary "openwrt_release: $(grep -E '^DISTRIB_(RELEASE|REVISION|TARGET|ARCH)=' "$f" | tr '\n' ' ')"
}

fetch() {
  local dir="$1"
  [ ! -e "$dir" ] || die "$dir already exists"
  if ! from_ghcr "$dir"; then
    echo "ghcr unavailable, falling back to the official tarball"
    sudo rm -rf "$dir"
    if ! from_tarball "$dir" "$OFFICIAL" official; then
      echo "official tarball unavailable, falling back to the mirror tarball"
      sudo rm -rf "$dir"
      from_tarball "$dir" "$MIRROR" mirror || die "no rootfs source available"
    fi
  fi
  check_release "$dir"
}

# ---- opkg feeds ---------------------------------------------------------------

check_signature_on() {
  grep -qx 'option check_signature' "$1/etc/opkg.conf" || die "opkg.conf lost 'option check_signature'"
  ls "$1/etc/opkg/keys/" | grep -q . || die "no usign keys in /etc/opkg/keys"
}

set_feeds() {
  local dir="$1" base="$2"
  sudo sed -i -E "s#^(src/gz [^ ]+ )https?://[^ ]+/(releases/${OPENWRT_VERSION}/)#\1${base}/\2#" \
    "$dir/etc/opkg/distfeeds.conf"
  cat "$dir/etc/opkg/distfeeds.conf"
  [ "$(grep -c "^src/gz [^ ]* ${base}/releases/${OPENWRT_VERSION}/" "$dir/etc/opkg/distfeeds.conf")" -eq \
    "$(grep -c '^src/gz ' "$dir/etc/opkg/distfeeds.conf")" ] || die "feed rewrite to $base incomplete"
}

# try_update <dir> <label>: 0 ok, 1 retryable; signature failure is fatal.
try_update() {
  local dir="$1" label="$2" log=/tmp/opkg-update.log rc=0 feeds passed t0
  t0=$(now)
  sudo timeout 300 chroot "$dir" /bin/sh -c 'opkg update' > "$log" 2>&1 || rc=$?
  cat "$log"
  if grep -q 'Signature check failed' "$log"; then
    die "opkg Packages.sig verification failed on $label feeds (no retry)"
  fi
  feeds=$(grep -c '^src/gz ' "$dir/etc/opkg/distfeeds.conf")
  passed=$(grep -c '^Signature check passed' "$log" || true)
  if [ "$rc" -eq 0 ] && [ "$passed" -eq "$feeds" ]; then
    summary "opkg feeds: $label, update in $(( $(now) - t0 )) s, Signature check passed ${passed}/${feeds}"
    return 0
  fi
  echo "opkg update on $label: rc=$rc, signatures passed ${passed}/${feeds} ($(( $(now) - t0 )) s)"
  # Retry/fallback only for download failures (uclient-fetch "wget returned"
  # = network/HTTP error) or the timeout; anything else is fatal.
  if [ "$rc" -eq 124 ] || grep -Eq 'Failed to download .*wget returned [0-9]+' "$log"; then
    return 1
  fi
  die "opkg update on $label failed for a non-download reason (no retry)"
}

opkg_update() {
  local dir="$1" i
  check_signature_on "$dir"
  set_feeds "$dir" "$MIRROR"
  for i in 1 2; do
    try_update "$dir" mirror && { check_signature_on "$dir"; return 0; }
    [ "$i" -lt 2 ] && sleep 15
  done
  echo "mirror feeds unavailable, falling back to the official feeds"
  set_feeds "$dir" "$OFFICIAL"
  for i in 1 2 3; do
    try_update "$dir" official && { check_signature_on "$dir"; return 0; }
    [ "$i" -lt 3 ] && sleep 15
  done
  die "opkg update failed on mirror and official feeds"
}

case "${1:-}" in
  fetch) [ $# -eq 2 ] || die "usage: $0 fetch <dir>"; fetch "$2" ;;
  opkg-update) [ $# -eq 2 ] || die "usage: $0 opkg-update <dir>"; opkg_update "$2" ;;
  *) die "usage: $0 fetch|opkg-update <dir>" ;;
esac
