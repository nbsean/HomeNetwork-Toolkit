#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run with sh, or with busybox ash and BUSYBOX pointing to the executable.
set -eu
installer="$(pwd)/scripts/install-openwrt.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/assets" "$work/tmp"
export TMPDIR="$work/tmp" FIXTURE="$work"
# Redirect installed payload paths in this fixture only. Invoke the disk stub
# explicitly because some BusyBox shells prefer built-in applets over PATH.
# shellcheck disable=SC2016
sed -e 's|"${member#.}"|"$FIXTURE/root${member#.}"|' \
    -e 's|df -k "\$mount"|"$FIXTURE/bin/df" -k "$mount"|' "$installer" > "$work/install"
installer="$work/install"
mkdir -p "$work/root/etc/config" "$work/root/usr/libexec/rpcd" "$work/data/usr/libexec/rpcd" "$work/data/etc/config"
echo customized > "$work/root/etc/config/homenet_web"
ln -s /usr/bin/homenet "$work/data/usr/libexec/rpcd/homenet"
echo default > "$work/data/etc/config/homenet_web"
unset https_proxy HTTPS_PROXY all_proxy ALL_PROXY http_proxy HTTP_PROXY
export PATH="$work/bin:$PATH"
if [ -n "${BUSYBOX:-}" ]; then
  for app in sh tr sed awk grep sha256sum; do ln -s "$BUSYBOX" "$work/bin/$app"; done
fi
for name in homenet_9.8.7-1_x86_64 homenet-web_9.8.7-1_all luci-app-homenet_9.8.7-1_all homenet-access_9.8.7-1_x86_64; do
  file=${name%%_*}
  printf 'Package: %s\nVersion: 9.8.7-1\nArchitecture: %s\nInstalled-Size: 4096\n' "$file" "${name#*_*_}" > "$work/control"
  tar -czf "$work/control.tar.gz" -C "$work" ./control
  echo "$name" > "$work/data/usr/$file"
  set -- "./usr/$file" ./etc/config/homenet_web
  if [ "$file" = luci-app-homenet ]; then set -- "$@" ./usr/libexec/rpcd/homenet; fi
  tar -czf "$work/data.tar.gz" -C "$work/data" "$@"
  tar -czf "$work/assets/$name.ipk" -C "$work" ./control.tar.gz ./data.tar.gz
done
(cd "$work/assets" && sha256sum *.ipk > sha256sums)
cat > "$work/bin/uci" <<'EOF'
#!/bin/sh
case "$3" in
  homenet_web.main.enabled) echo 0 ;;
  homenet_web.main.port) echo 18090 ;;
  *.enable|*.enabled) case "$MODE" in direct_retry|partial_offline) exit 1 ;; esac; echo 1 ;;
  *.mixed_port) echo 7890 ;;
  *authentication\[0\]) exit 0 ;;
  *.username) echo fixture ;;
  *.password) echo fixture-password ;;
  *) exit 1 ;;
esac
EOF
cat > "$work/bin/df" <<'EOF'
#!/bin/sh
# Three 4 KiB packages plus the 2048 KiB reserve require 2060 KiB.
available=32768
case "$MODE" in
  tight) available=2059 ;;
  after_backup)
    if [ -f "$FIXTURE/$MODE"/homenet-recovery.*/RECOVER.txt ]; then available=2059; fi ;;
esac
echo "flash 65536 32768 $available 50% /"
EOF
chmod +x "$work/bin/df"
cat > "$work/bin/opkg" <<'EOF'
#!/bin/sh
set -eu
case "$1" in
  print-architecture) echo 'arch x86_64 10' ;;
  compare-versions) [ "$2" = 9.8.6-1 ] && [ "$3" = '<' ] && [ "$4" = 9.8.7-1 ] ;;
  --noaction) [ "$2" = install ]; [ "$MODE" != blocked ] ;;
  status)
    if [ "$2" = homenet-access ] && [ "$MODE" = upgrade ];then echo 'Status: install user installed';fi
    if grep -qx installed "$FIXTURE/events";then echo 'Version: 9.8.7-1';exit 0;fi
    case "$MODE" in
      newer) echo 'Version: 9.8.7-2' ;;
      upgrade) echo 'Version: 9.8.6-1' ;;
      local_ok|local_hash|local_bytes|protected|after_backup|oldbad|installfail|same|stale|badlink) echo 'Version: 9.8.7-1' ;;
    esac ;;
  install)
    shift
    if [ "$MODE" = installfail ];then echo failed-install >> "$FIXTURE/events";exit 1;fi
    case "$MODE" in
      upgrade|access) [ "$#" = 4 ] ;;
      *) [ "$#" = 3 ] ;;
    esac
    for pkg do cmp "$pkg" "$FIXTURE/assets/${pkg##*/}"; done
    if [ "$MODE" = skipped ];then echo stale > "$FIXTURE/root/usr/homenet";fi
    echo installed >> "$FIXTURE/events" ;;
  *) exit 1 ;;
esac
EOF
for tool in ubus jsonfilter;do
  printf '%s\n' '#!/bin/sh' 'echo 9.8.7-1' > "$work/bin/$tool"
  chmod +x "$work/bin/$tool"
done
cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
set -eu
route=direct
if [ -n "${HTTPS_PROXY:-}" ]; then route=environment; fi
while [ "$#" -gt 0 ]; do
  case "$1" in
    *fixture-password*) exit 98 ;;
    -K) shift; [ "$(ls -l "$1" | cut -c1-10)" = "-rw-------" ]; grep -qx 'proxy-user = "fixture:fixture-password"' "$1"; route=proxy ;;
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
if [ "$route" = direct ] && [ "$name" = homenet-web_9.8.7-1_all.ipk ]; then
  case "$MODE" in
    partial|partial_timeout|partial_fallback|partial_offline)
      if [ ! -e "$out" ] || [ "$MODE" = partial_fallback ] || [ "$MODE" = partial_offline ]; then
        echo "direct partial" >> "$FIXTURE/events"
        printf 'partial' > "$out"
        case "$MODE" in partial_timeout|partial_offline) exit 28 ;; esac
        exit 18
      fi ;;
  esac
fi
echo "$route $name" >> "$FIXTURE/events"
case "$MODE:$route" in fallback:direct|corrupt:direct|unavailable:direct) exit 7 ;; esac
if [ "$MODE" = unavailable ]; then exit 7; fi
if [ "$name" = latest ]; then printf 'Location: https://example.invalid/tag/v9.8.7\r\n' > "$headers"; exit; fi
cp "$FIXTURE/assets/$name" "$out"
if [ "$name" = sha256sums ]; then
  case "$MODE" in
    duplicate) grep '^.*  homenet-access_' "$FIXTURE/assets/$name" >> "$out" ;;
    missing) grep -v '  homenet-access_' "$FIXTURE/assets/$name" > "$out" ;;
  esac
fi
if [ "$MODE" = damaged ] && [ "$name" = homenet-access_9.8.7-1_x86_64.ipk ]; then echo damaged >> "$out"; fi
if [ "$MODE" = oldbad ];then case "$out" in */homenet-recovery.*/*.ipk) echo broken >> "$out";;esac;fi
if [ "$MODE" = corrupt ] && [ "$name" = homenet-web_9.8.7-1_all.ipk ]; then echo broken >> "$out"; fi
EOF
chmod +x "$work/bin/"curl "$work/bin/"uci "$work/bin/"opkg
for MODE in direct direct_retry fallback unavailable corrupt partial partial_timeout partial_fallback partial_offline manual environment access upgrade minimal blocked duplicate missing damaged local_ok local_hash local_bytes protected oldbad installfail same stale newer skipped badlink tight after_backup; do
  export MODE
  cp "$work"/data/usr/homenet* "$work/data/usr/luci-app-homenet" "$work/root/usr/"
  target=/usr/bin/homenet
  if [ "$MODE" = badlink ]; then target=/wrong; fi
  ln -sfn "$target" "$work/root/usr/libexec/rpcd/homenet"
  if [ "$MODE" = stale ];then echo stale > "$work/root/usr/homenet-web";fi
  : > "$work/events"
  status=0
  case "$MODE" in
    local_*)
      mkdir "$work/$MODE"
      cp -R "$work/assets" "$work/$MODE/local"
      pin=$(sha256sum "$work/assets/sha256sums")
      if [ "$MODE" = local_hash ];then echo changed >>"$work/$MODE/local/sha256sums";fi
      if [ "$MODE" = local_bytes ];then echo changed >>"$work/$MODE/local/homenet_9.8.7-1_x86_64.ipk";fi
      sh "$installer" --protect "$work/$MODE" --previous "$work/$MODE/local" "${pin%% *}" ;;
    protected|oldbad|installfail|after_backup) mkdir "$work/$MODE"; sh "$installer" --protect "$work/$MODE" ;;
    access|duplicate|missing|damaged) sh "$installer" --with-access ;;
    minimal) sh "$installer" --no-luci --with-access ;;
    manual) sh "$installer" --proxy openclash ;;
    environment) HTTPS_PROXY=http://127.0.0.1:7890 sh "$installer" ;;
    *) sh "$installer" ;;
  esac > "$work/log" 2>&1 || status=$?
  [ -z "$(ls -A "$TMPDIR")" ]
  if grep -q fixture-password "$work/log"; then exit 1; fi
  case "$MODE" in
    tight|after_backup)
      if [ "$status" = 0 ] || ! grep -q 'need 2060 KiB writable, 2059 KiB available' "$work/log"; then
        echo "$MODE failed to enforce the 2060 KiB installation budget"
        grep '^ERROR: need .* KiB writable' "$work/log" || true
        exit 1
      fi
      if grep -qx installed "$work/events"; then exit 1; fi
      if [ "$MODE" = after_backup ]; then
        (cd "$work/$MODE"/homenet-recovery.* && sha256sum -c sha256sums >/dev/null)
      fi ;;
    same) [ "$status" = 0 ]; grep -qx installed "$work/events" ;;
    stale|newer|badlink)
      [ "$status" != 0 ]; if grep -qx installed "$work/events"; then exit 1; fi
      grep -q "No packages changed" "$work/log" ;;
    skipped)
      [ "$status" != 0 ]; grep -qx installed "$work/events"
      grep -q 'installed files differ' "$work/log" ;;
    access|upgrade|minimal)
      [ "$status" = 0 ]
      grep -qx installed "$work/events"
      grep -q 'remains disabled' "$work/log"
      grep -qx 'direct homenet-access_9.8.7-1_x86_64.ipk' "$work/events"
      if [ "$MODE" = minimal ]; then ! grep -q luci-app "$work/events"; fi ;;
    protected|local_ok)
      [ "$status" = 0 ]
      grep -qx installed "$work/events"
      (cd "$work/$MODE"/homenet-recovery.* && test -f RECOVER.txt && sha256sum -c sha256sums >/dev/null) ;;
    oldbad|local_hash|local_bytes) [ "$status" != 0 ]; ! grep -q 'installed' "$work/events" ;;
    installfail) [ "$status" != 0 ]; grep -qx failed-install "$work/events"
      (cd "$work/$MODE"/homenet-recovery.* && test -f RECOVER.txt && sha256sum -c sha256sums >/dev/null) ;;
    direct|direct_retry|fallback|partial|partial_timeout|partial_fallback|manual|environment) [ "$status" = 0 ]; grep -qx installed "$work/events" ;;
    *) [ "$status" != 0 ]; if grep -qx installed "$work/events"; then exit 1; fi ;;
  esac
  case "$MODE" in
    manual) [ "$(grep -c '^proxy ' "$work/events")" = 5 ] ;;
    partial|partial_timeout) [ "$(grep -c '^direct partial' "$work/events")" = 1 ]; grep -qx 'direct homenet-web_9.8.7-1_all.ipk' "$work/events" ;;
    partial_fallback) [ "$(grep -c '^direct partial' "$work/events")" = 2 ]; [ "$(grep -c '^proxy ' "$work/events")" = 2 ] ;;
    partial_offline) [ "$(grep -c '^direct partial' "$work/events")" = 2 ] ;;
    environment) [ "$(grep -c '^environment ' "$work/events")" = 5 ] ;;
    direct) [ "$(grep -c '^direct ' "$work/events")" = 5 ] ;;
    direct_retry) [ "$(grep -c '^direct ' "$work/events")" = 6 ]; grep -qx 'direct timeout' "$work/events" ;;
    fallback|corrupt) [ "$(grep -c '^direct ' "$work/events")" = 1 ]; [ "$(grep -c '^proxy ' "$work/events")" = 5 ] ;;
    unavailable) grep -qx 'proxy latest' "$work/events" ;;
  esac
  echo "$MODE passed"
done
