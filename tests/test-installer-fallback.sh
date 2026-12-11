#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run with sh, or with busybox ash and BUSYBOX pointing to the executable.
set -eu
installer="$(pwd)/scripts/install-openwrt.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/assets" "$work/tmp"
export TMPDIR="$work/tmp" FIXTURE="$work"
unset https_proxy HTTPS_PROXY all_proxy ALL_PROXY http_proxy HTTP_PROXY
export PATH="$work/bin:$PATH"
if [ -n "${BUSYBOX:-}" ]; then
  for app in sh tr sed awk grep sha256sum; do ln -s "$BUSYBOX" "$work/bin/$app"; done
fi
for name in homenet_9.8.7-1_x86_64 homenet-web_9.8.7-1_all luci-app-homenet_9.8.7-1_all; do
  echo "$name" > "$work/assets/$name.ipk"
done
(cd "$work/assets" && sha256sum *.ipk > sha256sums)
cat > "$work/bin/uci" <<'EOF'
#!/bin/sh
case "$3" in
  *.enable|*.enabled) [ "$MODE" != direct_retry ] || exit 1; echo 1 ;;
  *.mixed_port) echo 7890 ;;
  *authentication\[0\]) exit 0 ;;
  *.username) echo fixture ;;
  *.password) echo fixture-password ;;
  *) exit 1 ;;
esac
EOF
cat > "$work/bin/opkg" <<'EOF'
#!/bin/sh
set -eu
case "$1" in
  print-architecture) echo 'arch x86_64 10' ;;
  install) shift; [ "$#" = 3 ]; for pkg do cmp "$pkg" "$FIXTURE/assets/${pkg##*/}"; done; echo installed >> "$FIXTURE/events" ;;
  *) exit 1 ;;
esac
EOF
cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
set -eu
route=direct
while [ "$#" -gt 0 ]; do
  case "$1" in
    *fixture-password*) exit 98 ;;
    -K) shift; [ "$(stat -c %a "$1")" = 600 ]; grep -qx 'proxy-user = "fixture:fixture-password"' "$1"; route=proxy ;;
    -o) shift; out=$1 ;;
    -D) shift; headers=$1 ;;
    https://*) name=${1##*/} ;;
  esac
  shift
done
if [ "$MODE" = direct_retry ] && [ "$name" = latest ] && [ ! -s "$FIXTURE/events" ]; then
  echo "direct timeout" >> "$FIXTURE/events"
  exit 28
fi
echo "$route $name" >> "$FIXTURE/events"
case "$MODE:$route" in fallback:direct|corrupt:direct|unavailable:direct) exit 7 ;; esac
if [ "$MODE" = unavailable ]; then exit 7; fi
if [ "$name" = latest ]; then printf 'Location: https://example.invalid/tag/v9.8.7\r\n' > "$headers"; exit; fi
cp "$FIXTURE/assets/$name" "$out"
if [ "$MODE" = corrupt ] && [ "$name" = homenet-web_9.8.7-1_all.ipk ]; then echo broken >> "$out"; fi
EOF
chmod +x "$work/bin/"curl "$work/bin/"uci "$work/bin/"opkg
for MODE in direct direct_retry fallback unavailable corrupt; do
  export MODE
  : > "$work/events"
  status=0
  sh "$installer" > "$work/log" 2>&1 || status=$?
  [ -z "$(ls -A "$TMPDIR")" ]
  if grep -q fixture-password "$work/log"; then exit 1; fi
  case "$MODE" in
    direct|direct_retry|fallback) [ "$status" = 0 ]; grep -qx installed "$work/events" ;;
    *) [ "$status" != 0 ]; if grep -qx installed "$work/events"; then exit 1; fi ;;
  esac
  case "$MODE" in
    direct) [ "$(grep -c '^direct ' "$work/events")" = 5 ] ;;
    direct_retry) [ "$(grep -c '^direct ' "$work/events")" = 6 ]; grep -qx 'direct timeout' "$work/events" ;;
    fallback|corrupt) [ "$(grep -c '^direct ' "$work/events")" = 1 ]; [ "$(grep -c '^proxy ' "$work/events")" = 5 ] ;;
    unavailable) grep -qx 'proxy latest' "$work/events" ;;
  esac
  echo "$MODE passed"
done
