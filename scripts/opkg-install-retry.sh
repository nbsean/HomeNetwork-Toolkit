#!/usr/bin/env bash
# CI helper for the OpenWrt rootfs workflows: `opkg install` inside a chroot,
# retried ONLY when every failure line is a package download failure
# (downloads.openwrt.org 503 / wget returned 8). Any dependency or
# architecture resolution error fails immediately and is never retried.
#
# Usage: opkg-install-retry.sh <rootfs> <package|/path.ipk>...
#        opkg-install-retry.sh --self-test
set -euo pipefail

MAX_ATTEMPTS=3
SLEEP_SECS=15

# Markers of a real resolution problem: never retry when any is present.
RESOLUTION_RE='Unknown package|Cannot satisfy|incompatible with the architectures|cannot find dependency|unresolved|conflicts with|Package size mismatch|SHA256 mismatch|MD5 mismatch'
# Error lines that a download failure produces. `opkg_install_cmd: Cannot
# install package X.` is opkg's consequential summary of the download
# failure; it is accepted only together with at least one real download line.
DOWNLOAD_LINE_RE='opkg_download: Failed to download .*wget returned [0-9]+|opkg_install_pkg: Failed to download |opkg_install_cmd: Cannot install package '
DOWNLOAD_CORE_RE='wget returned [0-9]+|Failed to download '

# is_download_only <file>: exit 0 iff the opkg output shows download failures
# only (retry is allowed); exit 1 otherwise. The matched lines are printed.
is_download_only() {
  local out="$1" errs
  if grep -Eiq "$RESOLUTION_RE" "$out"; then
    return 1
  fi
  # opkg lists errors as " * <func>: <msg>" under "Collected errors:".
  errs=$(grep -E '^ \* ' "$out" || true)
  [ -n "$errs" ] || return 1
  if printf '%s\n' "$errs" | grep -Ev "$DOWNLOAD_LINE_RE" | grep -q .; then
    return 1
  fi
  printf '%s\n' "$errs" | grep -Eq "$DOWNLOAD_CORE_RE" || return 1
  printf '%s\n' "$errs"
  return 0
}

self_test() {
  local d; d=$(mktemp -d)
  # sample 1: dependency resolution failure -> must NOT retry
  cat > "$d/dep.txt" <<'EOF'
Unknown package 'bash'.
Collected errors:
 * pkg_hash_check_unresolved: cannot find dependency bash for homenet
 * pkg_hash_fetch_best_installation_candidate: Packages for homenet found, but incompatible with the architectures configured
 * opkg_install_cmd: Cannot install package homenet.
EOF
  # sample 2: pure download failure (real 2026-11-28 log) -> retry
  cat > "$d/dl.txt" <<'EOF'
Installing libreadline8 (8.2-1) to root...
Downloading https://downloads.openwrt.org/releases/23.05.5/packages/x86_64/base/libreadline8_8.2-1_x86_64.ipk
Collected errors:
 * opkg_download: Failed to download https://downloads.openwrt.org/releases/23.05.5/packages/x86_64/base/libreadline8_8.2-1_x86_64.ipk, wget returned 8.
 * opkg_install_pkg: Failed to download libreadline8. Perhaps you need to run 'opkg update'?
 * opkg_install_cmd: Cannot install package python3.
EOF
  # sample 3: download failure mixed with a resolution error -> must NOT retry
  cat > "$d/mixed.txt" <<'EOF'
Collected errors:
 * opkg_download: Failed to download https://downloads.openwrt.org/x.ipk, wget returned 8.
 * satisfy_dependencies_for: Cannot satisfy the following dependencies for homenet:
 * 	bash
EOF
  # sample 4: only the consequential summary line, no download line -> NOT retry
  cat > "$d/summary.txt" <<'EOF'
Collected errors:
 * opkg_install_cmd: Cannot install package homenet.
EOF
  local fail=0
  if is_download_only "$d/dep.txt" >/dev/null; then echo "SELF-TEST FAIL: dependency failure classified as download"; fail=1; else echo "self-test ok: dependency failure -> no retry"; fi
  if is_download_only "$d/dl.txt" >/dev/null; then echo "self-test ok: download failure -> retry"; else echo "SELF-TEST FAIL: download failure not classified as download"; fail=1; fi
  if is_download_only "$d/mixed.txt" >/dev/null; then echo "SELF-TEST FAIL: mixed failure classified as download"; fail=1; else echo "self-test ok: mixed failure -> no retry"; fi
  if is_download_only "$d/summary.txt" >/dev/null; then echo "SELF-TEST FAIL: bare summary classified as download"; fail=1; else echo "self-test ok: bare 'Cannot install package' -> no retry"; fi
  rm -rf "$d"
  return "$fail"
}

if [ "${1:-}" = "--self-test" ]; then
  self_test
  exit $?
fi

[ $# -ge 2 ] || { echo "usage: $0 <rootfs> <package>..." >&2; exit 2; }
rootfs="$1"; shift
log=$(mktemp)
for i in $(seq 1 "$MAX_ATTEMPTS"); do
  rc=0
  # same invocation as before (sh -c inside the chroot); success == exit 0
  sudo chroot "$rootfs" /bin/sh -c 'opkg install "$@"' sh "$@" > "$log" 2>&1 || rc=$?
  cat "$log"
  if [ "$rc" -eq 0 ]; then
    rm -f "$log"
    exit 0
  fi
  if ! matched=$(is_download_only "$log"); then
    echo "opkg install attempt $i/$MAX_ATTEMPTS failed (exit $rc): not a pure download failure, no retry"
    rm -f "$log"
    exit 1
  fi
  echo "opkg install attempt $i/$MAX_ATTEMPTS failed (exit $rc): download failure only:"
  printf '%s\n' "$matched"
  if [ "$i" -lt "$MAX_ATTEMPTS" ]; then sleep "$SLEEP_SECS"; fi
done
rm -f "$log"
echo "opkg install failed after $MAX_ATTEMPTS attempts (download failures)"
exit 1
