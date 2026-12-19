#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run with sh, or with busybox ash and BUSYBOX pointing to the executable.
set -eu
installer="$(pwd)/scripts/install-openwrt.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/assets" "$work/tmp"
export TMPDIR="$work/tmp" FIXTURE="$work"
# Isolate payload, package hooks and config even on a provisioned router.
# Simulate interruption only in the child installer. Invoke the disk stub
# explicitly because some BusyBox shells prefer built-in applets over PATH.
# shellcheck disable=SC2016
sed -e 's|/etc/init.d/homenet-media|"$FIXTURE/root/etc/init.d/homenet-media"|g' \
    -e 's|"${member#.}"|"$FIXTURE/root${member#.}"|' \
    -e 's|^run_dir=/var/run/homenet$|run_dir="$FIXTURE/run"|' \
    -e 's|^tx_dir=/root/openclash_backups$|tx_dir="$FIXTURE/tx"|' \
    -e 's|^cfg_dir=/etc/homenet$|cfg_dir="$FIXTURE/root/etc/homenet"|' \
    -e 's|installed="/usr/lib/opkg/|installed="$FIXTURE/root/usr/lib/opkg/|' \
    -e 's|"/\$f"|"$FIXTURE/root/$f"|g' \
    -e 's|"/\$file"|"$FIXTURE/root/$file"|g' \
    -e 's|(cd / && sha256sum|(cd "$FIXTURE/root" \&\& sha256sum|g' \
    -e 's|-C / "\$@"|-C "$FIXTURE/root" "$@"|' \
    -e 's|/usr/bin/homenet-access manage|"$FIXTURE/mock-access" manage|' \
    -e 's|/proc/meminfo|"$FIXTURE/meminfo"|' \
    -e 's|^  sleep 2$|  :|' \
    -e '/^record_phase checking-files$/a\
if [ "$MODE" = stop_files ]; then exit 93; fi' \
    -e '/^record_phase checking-services$/a\
if [ "$MODE" = stop_services ]; then exit 93; fi' \
    -e 's|df -k "\$mount"|"$FIXTURE/bin/df" -k "$mount"|' "$installer" > "$work/install"
installer="$work/install"
echo 'MemAvailable: 65536 kB' > "$work/meminfo"
mkdir -p "$work/root/etc/config" "$work/root/etc/homenet" "$work/root/usr/libexec/rpcd" "$work/data/usr/libexec/rpcd" "$work/data/etc/config"
echo customized > "$work/root/etc/config/homenet_web"
ln -s /usr/bin/homenet "$work/data/usr/libexec/rpcd/homenet"
echo default > "$work/data/etc/config/homenet_web"
unset https_proxy HTTPS_PROXY all_proxy ALL_PROXY http_proxy HTTP_PROXY
export PATH="$work/bin:$PATH"
printf '#!/bin/sh\nexit 1\n' > "$work/bin/tailscale"
chmod 755 "$work/bin/tailscale"
if [ -n "${BUSYBOX:-}" ]; then
  for app in sh tr sed awk grep sha256sum; do ln -s "$BUSYBOX" "$work/bin/$app"; done
fi
for name in homenet_9.8.7-1_x86_64 homenet-web_9.8.7-1_all luci-app-homenet_9.8.7-1_all homenet-access_9.8.7-1_x86_64; do
  file=${name%%_*}
  printf 'Package: %s\nVersion: 9.8.7-1\nArchitecture: %s\nInstalled-Size: 4096\n' "$file" "${name#*_*_}" > "$work/control"
  case "$file" in
    homenet-web) echo 'Depends: uhttpd, uhttpd-mod-ubus, rpcd, homenet (>= 4.0.0)' >> "$work/control" ;;
    luci-app-homenet) echo 'Depends: luci-base, rpcd, homenet (>= 4.0.0)' >> "$work/control" ;;
    homenet-access) echo 'Depends: tailscale' >> "$work/control" ;;
  esac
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
  --noaction)
    [ "$2" = install ]
    if [ -e "$FIXTURE/offline" ]; then echo preflight >> "$FIXTURE/events"; fi
    if [ -e "$FIXTURE/change-at-preflight" ]; then echo added > "$FIXTURE/root/etc/homenet/intent.json"; fi
    [ "$MODE" != blocked ] ;;
  status)
    case "$2" in
      luci-base|uhttpd|uhttpd-mod-ubus|rpcd|tailscale)
        if [ "$MODE:$2" = missing_ts:tailscale ]; then exit 0; fi
        if [ "$MODE:$2" != offline_dep:rpcd ]; then echo 'Status: install user installed'; fi
        exit 0 ;;
    esac
    if grep -qx installed "$FIXTURE/events" || { [ "$2" = homenet-web ] && [ -e "$FIXTURE/web-installed" ]; }; then
      if [ "$2" = homenet-access ] && ! grep -qx installed-access "$FIXTURE/events"; then exit 0; fi
      echo 'Version: 9.8.7-1'
      if [ -f "$FIXTURE/unpacked-$2" ]; then echo 'Status: install user unpacked'
      else echo 'Status: install user installed'; fi
      exit 0
    fi
    case "$MODE" in
      legacy_access) if [ "$2" = homenet-access ]; then echo 'Version: 4.12.0-1';echo 'Status: install user installed';echo 'Depends: wireguard-tools, ip-full';fi ;;
      duplicate_versions) echo 'Version: 9.8.6-1'; echo 'Version: 9.8.5-1' ;;
      missing_version) echo 'Status: install user installed' ;;
      malformed_version) echo 'Version: 9.8.6-1 truncated' ;;
      core_only) if [ "$2" = homenet ]; then echo 'Version: 9.8.6-1'; echo 'Status: install user installed'; fi ;;
      newer) echo 'Version: 9.8.7-2' ;;
      upgrade) echo 'Version: 9.8.6-1'; echo 'Status: install user installed' ;;
      offline_old|offline_full)
        if [ "$2" != homenet-access ] || [ "$MODE" = offline_full ]; then
          echo 'Version: 9.8.6-1'; echo 'Status: install user installed'
        fi ;;
      backup_fetch)
        if [ "$2" != homenet-access ]; then echo 'Version: 9.8.7-1'; echo 'Status: install user installed'; fi ;;
      local_ok|local_hash|local_bytes|protected|stop_files|stop_services|after_backup|oldbad|installfail|same|stale|badlink) echo 'Version: 9.8.7-1' ;;
    esac ;;
  install)
    shift
    if [ "$MODE" = installfail ];then echo failed-install >> "$FIXTURE/events";exit 1;fi
    case "$MODE" in
      upgrade|access|offline_full) [ "$#" = 4 ] ;;
      offline_minimal) [ "$#" = 2 ] ;;
      *) [ "$#" = 3 ] ;;
    esac
    for pkg do
      cmp "$pkg" "$FIXTURE/assets/${pkg##*/}"
      case "$pkg" in homenet-access_*) echo installed-access >> "$FIXTURE/events" ;; esac
    done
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
if [ -e "$FIXTURE/offline" ]; then echo network >> "$FIXTURE/events"; exit 97; fi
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
for MODE in missing_ts legacy_access duplicate_versions missing_version malformed_version pending_exit task_busy tx_busy gate_busy direct direct_retry fallback unavailable corrupt partial partial_timeout partial_fallback partial_offline manual environment access upgrade minimal blocked duplicate missing damaged local_ok local_hash local_bytes protected oldbad installfail same stale newer skipped badlink tight after_backup stop_files stop_services; do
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
    protected|oldbad|installfail|after_backup|stop_files|stop_services) mkdir "$work/$MODE"; sh "$installer" --protect "$work/$MODE" ;;
    task_busy|tx_busy|gate_busy)
      mkdir -p "$work/run" "$work/tx"
      (
        case "$MODE" in
          task_busy) exec 7>"$work/run/task.lock"; flock -n 7 ;;
          tx_busy) exec 7>"$work/tx/.homenet.lock"; flock -n 7 ;;
          gate_busy) mkdir "$work/run/upgrade.guard" ;;
        esac
        sh "$installer"
      ) ;;
    pending_exit) touch "$work/root/etc/homenet/ts-exit-pending"; sh "$installer" --with-access ;;
    missing_ts|access|duplicate|missing|damaged) sh "$installer" --with-access ;;
    minimal) sh "$installer" --no-luci --with-access ;;
    manual) sh "$installer" --proxy openclash ;;
    environment) HTTPS_PROXY=http://127.0.0.1:7890 sh "$installer" ;;
    *) sh "$installer" ;;
  esac > "$work/log" 2>&1 || status=$?
  if [ "$MODE" = stop_files ];then cp "$work/log" "$work/stop_files.log";fi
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
    task_busy|tx_busy|gate_busy)
      [ "$status" != 0 ] && grep -q 'transaction busy' "$work/log" || exit 1
      if grep -qx installed "$work/events"; then exit 1; fi
      if [ "$MODE" = gate_busy ]; then rmdir "$work/run/upgrade.guard"; fi
      [ ! -e "$work/run/upgrade.guard" ] ;;
    same) [ "$status" = 0 ]; grep -qx installed "$work/events" ;;
    missing_ts|legacy_access|duplicate_versions|missing_version|malformed_version|pending_exit|stale|newer|badlink)
      rm -f "$work/root/etc/homenet/ts-exit-pending"
      [ "$status" != 0 ]; if grep -qx installed "$work/events"; then exit 1; fi
      case "$MODE" in
        duplicate_versions|missing_version|malformed_version) grep -q 'ambiguous installed version' "$work/log" ;;
        newer) grep -q 'version comparison failed .*opkg rc=' "$work/log" ;;
      esac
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
    stop_files|stop_services)
      [ "$status" = 93 ]
      grep -qx installed "$work/events"
      (cd "$work/$MODE"/homenet-recovery.* && grep -qx "checking-${MODE#stop_}" phase &&
        test -s config.tgz && sha256sum -c sha256sums >/dev/null) ;;
    protected|local_ok)
      [ "$status" = 0 ]
      grep -qx installed "$work/events"
      (cd "$work/$MODE"/homenet-recovery.* && grep -qx verified phase && test -f RECOVER.txt && sha256sum -c sha256sums >/dev/null) ;;
    oldbad|local_hash|local_bytes) [ "$status" != 0 ]; ! grep -q 'installed' "$work/events" ;;
    installfail) [ "$status" != 0 ]; grep -qx failed-install "$work/events"
      (cd "$work/$MODE"/homenet-recovery.* && grep -qx installing phase && test -f RECOVER.txt && sha256sum -c sha256sums >/dev/null) ;;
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

# Preserve the digest received on the original run. Even a valid marker
# cannot authorize a different target, changed config or damaged old IPK.
set -- "$work"/stop_files/homenet-recovery.*
dir=$1
pin=$(sed -n 's/^Resume SHA256: //p' "$work/stop_files.log")
[ "${#pin}" = 64 ]
MODE=resume
export MODE
: > "$work/events"
echo installed >> "$work/events"
resume() {
  sh "$installer" --version v9.8.7 --resume "$dir" "$pin" "$@" > "$work/log" 2>&1
}
expect_refusal() {
  if resume "$@";then echo "unexpected resume success";exit 1;fi
  [ "$(grep -c '^installed$' "$work/events")" = 1 ]
}
echo verified > "$dir/phase"
expect_refusal --no-luci
forward=$(sha256sum "$work/assets/sha256sums")
expect_refusal --forward "${forward%% *}"
expect_refusal --forward "$pin"
expect_refusal --protect "$work"
expect_refusal --resume "$dir" "$pin"
pin0=$pin
pin=0000000000000000000000000000000000000000000000000000000000000000
expect_refusal
pin=$pin0
echo changed > "$work/root/etc/config/homenet_web"
expect_refusal
echo customized > "$work/root/etc/config/homenet_web"
chmod 755 "$dir"
expect_refusal
chmod 700 "$dir"
mv "$dir/target.sha256" "$dir/hidden"
ln -s hidden "$dir/target.sha256"
expect_refusal
rm "$dir/target.sha256"
mv "$dir/hidden" "$dir/target.sha256"
# No phase file after an interrupted write. A second interruption during
# resume must leave the original recovery set usable.
rm "$dir/phase"
MODE=stop_services
resume && exit 1 || [ "$?" = 93 ]
grep -qx checking-services "$dir/phase"
MODE=resume
resume
grep -qx verified "$dir/phase"
[ "$(grep -c '^installed$' "$work/events")" = 1 ]
: > "$work/events"
resume
grep -qx installed "$work/events"
echo damaged >> "$dir/homenet_9.8.7-1_x86_64.ipk"
expect_refusal
echo 'resume passed'

# Model two independently pinned releases without downloading anything.
# Old payload bytes match the installed fixtures, the package versions differ.
rewrite_ipk() (
  cd "$work" || exit 1
  tar -xzOf "assets/$1" ./control.tar.gz | tar -xzO ./control | sed "$2" > control
  tar -czf control.tar.gz ./control
  tar -xzOf "assets/$1" ./data.tar.gz > data.tar.gz
  tar -czf "$3" ./control.tar.gz ./data.tar.gz
)
mkdir "$work/old" "$work/backup" "$work/prepare"
for src in "$work"/assets/*.ipk; do
  rewrite_ipk "${src##*/}" 's/9.8.7-1/9.8.6-1/' "$work/old/$(basename "$src" | sed 's/9.8.7-1/9.8.6-1/')"
done
(cd "$work/old" && sha256sum *.ipk > sha256sums)
oldpin=$(sha256sum "$work/old/sha256sums"); oldpin=${oldpin%% *}
targetpin=${forward%% *}
MODE=backup_fetch
: > "$work/events"
sh "$installer" --backup-only "$work/backup" > "$work/log" 2>&1
[ "$(grep -c '^direct ' "$work/events")" = 4 ]
if grep -Eq 'latest|installed|homenet-access' "$work/events"; then exit 1; fi
grep -q '^Backup SHA256: ' "$work/log"
echo 'standalone backup of installed release only passed'

# All remaining scenarios must stay offline, including failed preflight.
touch "$work/offline"
: > "$work/events"
no_network() {
  [ -z "$(ls -A "$TMPDIR")" ]
  if grep -qx network "$work/events"; then echo 'unexpected asset download'; exit 1; fi
}
refuse_offline() {
  if sh "$installer" "$@" > "$work/log" 2>&1; then echo 'unexpected offline success'; exit 1; fi
  if grep -qx installed "$work/events"; then echo 'unexpected package write'; exit 1; fi
  no_network
}
MODE=offline_full
sh "$installer" --backup-only "$work/backup" --previous "$work/old" "$oldpin" > "$work/log" 2>&1
backup=$(sed -n 's/^Recovery directory: //p' "$work/log")
backup_pin=$(sed -n 's/^Backup SHA256: //p' "$work/log")
[ "${#backup_pin}" = 64 ] && [ -n "$backup" ] && [ ! -f "$backup/target.sha256" ] || exit 1
[ ! -s "$work/events" ]
(cd "$backup" && test -s config.tgz && test -f homenet-access_9.8.6-1_x86_64.ipk && sha256sum -c sha256sums >/dev/null)
cfg="$work/root/etc/homenet"
sh "$installer" --check-rollback "$backup" "$backup_pin" > "$work/log" 2>&1
grep -q 'Current settings match' "$work/log"
[ ! -e "$cfg/.cfg.lock" ] && [ ! -e "$backup/phase" ] && [ ! -s "$work/events" ] || exit 1
# Single data pass after the listing, including irregular block boundaries.
# Count outer payload reads independently of the control-file reads.
(
  input=$work/stream-set
  cp -R "$backup" "$input"
  pkg=homenet_9.8.6-1_x86_64.ipk
  mkdir "$work/stream"
  tar -xzOf "$input/$pkg" ./control.tar.gz > "$work/stream/control.tar.gz"
  dd if=/dev/zero of="$work/root/usr/aligned" bs=8192 count=1 2>/dev/null
  dd if=/dev/zero of="$work/root/usr/uneven" bs=8833 count=1 2>/dev/null
  : > "$work/root/usr/empty"
  echo trailing > "$work/root/usr/last"
  tar -czf "$work/stream/data.tar.gz" -C "$work/root" ./usr/aligned ./usr/empty ./usr/uneven ./usr/homenet ./usr/last
  tar -czf "$input/$pkg" -C "$work/stream" ./control.tar.gz ./data.tar.gz
  (cd "$input" && sha256sum *.ipk RECOVER.txt config.sha256 config.tgz > sha256sums)
  sum=$(sha256sum "$input/sha256sums")
  set -- --check-rollback "$input" "${sum%% *}"
  # shellcheck disable=SC2016
  sed -e '/^payload_digests() {/i\
count_tar() { echo read >> "$FIXTURE/passes"; if [ -f "$FIXTURE/drop" ]; then cp "$FIXTURE/drop" "$FIXTURE/meminfo"; fi; tar "$@"; }' \
    -e 's/tar -xzOf "$source_ipk"/count_tar -xzOf "$source_ipk"/g' "$installer" > "$work/counted"
  installer=$work/counted
  sh "$installer" "$@" > "$work/log" 2>&1
  if dd iflag=fullblock bs=1 count=0 </dev/null 2>/dev/null; then
    [ "$(wc -l < "$work/passes")" -eq 8 ]
    # Initial resources are sufficient, then the first payload lowers
    # MemAvailable. Remaining packages must switch modes or stop.
    : > "$work/passes"
    echo 'MemAvailable: 25599 kB' > "$work/drop"
    sh "$installer" "$@" > "$work/log" 2>&1
    [ "$(wc -l < "$work/passes")" -gt 8 ]
    : > "$work/passes"
    echo 'MemAvailable: 25600 kB' > "$work/meminfo"
    echo 'MemAvailable: 24575 kB' > "$work/drop"
    refuse_offline "$@"
    grep -q 'less than 24 MiB' "$work/log"
    [ "$(wc -l < "$work/passes")" -eq 2 ]
    rm "$work/drop"
    : > "$work/passes"
    echo 'MemAvailable: 24576 kB' > "$work/meminfo"
    sh "$installer" "$@" > "$work/log" 2>&1
    [ "$(wc -l < "$work/passes")" -gt 8 ]
    echo 'MemAvailable: 24575 kB' > "$work/meminfo"
    refuse_offline "$@"
    grep -q 'less than 24 MiB' "$work/log"
    echo 'MemAvailable: 65536 kB' > "$work/meminfo"
    : > "$work/passes"
    sed 's/LC_ALL=C tar -tvf -/cat/' "$work/counted" > "$work/no-verbose"
    sh "$work/no-verbose" "$@" > "$work/log" 2>&1
    [ "$(wc -l < "$work/passes")" -gt 8 ]
    # A truncated or oversized final stream must fail even after all
    # complete members have matched. No second, less strict attempt.
    for trailer in : 'printf xx'; do
      sed "s/printf x) | hash_members/$trailer) | hash_members/" "$work/counted" > "$work/cut"
      installer=$work/cut
      refuse_offline "$@"
      grep -q 'installed files or hooks do not match' "$work/log"
    done
  fi
  # shellcheck disable=SC2016
  sed 's/\&\& dd iflag=fullblock bs=1 count=0/\&\& false/' "$work/counted" > "$work/minimal"
  installer=$work/minimal
  sh "$installer" "$@" > "$work/log" 2>&1
  echo tampered > "$work/root/usr/last"
  refuse_offline "$@"
  installer=$work/counted
  refuse_offline "$@"
  grep -q 'installed files or hooks do not match' "$work/log"
)
echo 'streamed and minimal-tool recovery checks passed'

(
  MODE=offline_old
  refuse_offline --check-rollback "$backup" "$backup_pin"
  grep -q 'homenet-access .*not installed' "$work/log"
)
cp "$work/root/usr/homenet" "$work/saved"
echo modified > "$work/root/usr/homenet"
refuse_offline --check-rollback "$backup" "$backup_pin"
grep -q 'same version, installed files or hooks do not match' "$work/log"
mv "$work/saved" "$work/root/usr/homenet"
refuse_offline --check-rollback "$backup" "$backup_pin" --version v9.8.7
refuse_offline --check-rollback "$backup" "$targetpin"
mv "$backup/homenet_9.8.6-1_x86_64.ipk" "$work/held.ipk"
refuse_offline --check-rollback "$backup" "$backup_pin"
grep -q 'missing or unsafe' "$work/log"
mv "$work/held.ipk" "$backup/homenet_9.8.6-1_x86_64.ipk"
echo canary-edit > "$cfg/secrets.yaml"
refuse_offline --check-rollback "$backup" "$backup_pin"
grep -q 'configuration or credentials differ' "$work/log"
if grep -q canary "$work/log"; then exit 1; fi
rm "$cfg/secrets.yaml"
echo 'read-only pinned rollback, missing package and live drift checks passed'

# A writer pauses between vault and intent publication, then dies. The
# lock goes away, but all transaction states must continue blocking backup.
busy_backup() {
  refuse_offline --backup-only "$work/backup" --previous "$work/old" "$oldpin"
  if grep -q 'Backup SHA256:' "$work/log"; then exit 1; fi
}
touch "$cfg/.cfg.lock"
(
  exec 8<"$cfg/.cfg.lock"
  flock -n 8
  busy_backup
  grep -q 'configuration busy' "$work/log"
  mkdir "$cfg/.cfg-txn"
  echo canary-new > "$cfg/secrets.yaml"
  echo canary-old > "$cfg/intent.json"
  busy_backup
)
for marker in .cfg-txn .cfg-stage .cfg-done; do
  mkdir -p "$cfg/$marker"
  busy_backup
  grep -q 'unfinished configuration transaction' "$work/log"
  refuse_offline --check-rollback "$backup" "$backup_pin"
  grep -q 'unfinished configuration transaction' "$work/log"
  rmdir "$cfg/$marker"
done
echo '{"schema_version":1}' > "$cfg/intent.json"
cat > "$work/bin/jsonfilter" <<'EOF'
#!/bin/sh
if [ "$1" = -i ]; then grep -q schema_version "$2" && echo 1; exit; fi
case "$2" in
  '@.runtime.state') echo "${TEST_STATE:-stopped}" ;;
  '@.config.loaded_state') echo "${TEST_LOAD:-not_loaded}" ;;
  *) echo 9.8.7-1 ;;
esac
EOF
(
  # Older routers lack the flock applet. Exercise the identity fence by
  # replacing a file with byte-identical data between its two observations.
  saved=$installer
  installer=$work/noflock
  sed 's/if command -v flock .*; then/if false; then/' "$saved" > "$installer"
  sh "$installer" --backup-only "$work/backup" --previous "$work/old" "$oldpin" > "$work/log" 2>&1
  paired=$(sed -n 's/^Recovery directory: //p' "$work/log")
  paired_pin=$(sed -n 's/^Backup SHA256: //p' "$work/log")
  sh "$installer" --check-rollback "$paired" "$paired_pin" > "$work/log" 2>&1
  grep -q 'Current settings match' "$work/log"
  # shellcheck disable=SC2016
  sed '/^  after=$(cfg_mark)/i\
  cp "$cfg_dir/secrets.yaml" "$cfg_dir/copy" \&\& mv "$cfg_dir/copy" "$cfg_dir/secrets.yaml"' "$installer" > "$work/replace"
  installer=$work/replace
  busy_backup
  grep -q 'configuration snapshot not verified' "$work/log"
)
rm "$cfg/secrets.yaml" "$cfg/intent.json"
echo 'exclusive save lock, interrupted transaction and lockless snapshot fence passed'

# A mismatched tar can be individually checksummed. Its contents must
# also match the independently recorded member digests.
(
  broken=$work/mixed
  cp -R "$backup" "$broken"
  echo mismatched > "$work/root/etc/config/homenet_web"
  tar -czf "$broken/config.tgz" -C "$work/root" etc/config/homenet_web
  echo customized > "$work/root/etc/config/homenet_web"
  (cd "$broken" && sha256sum homenet*.ipk luci*.ipk RECOVER.txt config.tgz config.sha256 > sha256sums)
  bad_pin=$(sha256sum "$broken/sha256sums")
  refuse_offline --check-rollback "$broken" "${bad_pin%% *}"
  grep -q 'inconsistent configuration archive' "$work/log"
)
echo 'rollback archive bytes independently verified against the settings manifest'
refuse_offline --backup-only "$work/backup" --previous "$work/old" "$targetpin"
mkdir -p "$work/root/usr/lib/opkg/info"
touch "$work/root/usr/lib/opkg/info/homenet.postinst"
refuse_offline --backup-only "$work/backup" --previous "$work/old" "$oldpin"
grep -q 'does not match installed homenet' "$work/log"
rm "$work/root/usr/lib/opkg/info/homenet.postinst"
refuse_offline --backup-only "$work/backup" --version v9.8.7
refuse_offline --backup-only "$work/backup" --protect "$work/prepare"
set -- --version v9.8.7 --offline "$work/assets" "$targetpin"
refuse_offline "$@" --resume "$backup" "$backup_pin"
refuse_offline "$@" --proxy openclash
refuse_offline "$@" --protect "$work/prepare"
refuse_offline "$@" --prepare-only
refuse_offline --offline "$work/assets" "$targetpin"
refuse_offline --version v9.8.7 --offline "$work/assets" "$oldpin"
echo 'pinned standalone backup and option guards passed'
mkdir -p "$work/root/etc/init.d"
cat > "$work/root/etc/init.d/homenet-media" <<'MEDIA'
#!/bin/sh
[ "$1" = running ] || exit 42
[ "$TEST_MEDIA" = running ]
MEDIA
chmod +x "$work/root/etc/init.d/homenet-media"
export TEST_MEDIA=running TEST_STATE=running TEST_LOAD=loaded

MODE=offline_old
sh "$installer" "$@" --protect "$work/prepare" --previous "$backup" "$backup_pin" --prepare-only > "$work/log" 2>&1
dir=$(sed -n 's/^Recovery directory: //p' "$work/log")
pin=$(sed -n 's/^Resume SHA256: //p' "$work/log")
[ "${#pin}" = 64 ] && [ -n "$dir" ] && [ "$(cat "$work/events")" = preflight ] || exit 1
(cd "$dir" && grep -qx prepared phase && test -s target.sha256 && sha256sum -c sha256sums >/dev/null)
sh "$installer" --check-rollback "$dir" "$pin" > "$work/log" 2>&1
grep -q 'Current settings match' "$work/log"
grep -qx prepared "$dir/phase"
(
  MODE=offline_full
  refuse_offline --check-rollback "$dir" "$pin"
  grep -q 'homenet-access installed but absent' "$work/log"
)
mkdir "$cfg/.cfg-txn"
refuse_offline "$@" --resume "$dir" "$pin"
grep -q 'unfinished configuration transaction' "$work/log"
rmdir "$cfg/.cfg-txn"
echo 'protected-set review left the phase unchanged and unsettled resume was refused'
refuse_offline "$@" --resume "$dir" "$pin" --no-luci
refuse_offline "$@" --resume "$dir" "$pin" --forward "$targetpin"
echo changed > "$work/root/etc/config/homenet_web"
refuse_offline "$@" --resume "$dir" "$pin"
rm "$work/root/etc/config/homenet_web"
refuse_offline "$@" --resume "$dir" "$pin"
ln -s "$work/absent" "$work/root/etc/config/homenet_web"
refuse_offline "$@" --resume "$dir" "$pin"
rm "$work/root/etc/config/homenet_web"
echo customized > "$work/root/etc/config/homenet_web"
for added in intent.json secrets.yaml; do
  echo added > "$work/root/etc/homenet/$added"
  refuse_offline "$@" --resume "$dir" "$pin"
  grep -q 'configuration mismatch' "$work/log"
  rm "$work/root/etc/homenet/$added"
done
touch "$work/change-at-preflight"
refuse_offline "$@" --resume "$dir" "$pin"
grep -q 'live settings changed' "$work/log"
rm "$work/change-at-preflight" "$work/root/etc/homenet/intent.json"
echo 'resume checks for added, deleted, replaced and preflight-changed configuration passed'
MODE=stop_services
resume --offline "$work/assets" "$targetpin" && exit 1 || [ "$?" = 93 ]
grep -qx checking-services "$dir/phase"
MODE=resume
resume --offline "$work/assets" "$targetpin"
grep -qx verified "$dir/phase"
sh "$installer" "$@" > "$work/log" 2>&1
[ "$(grep -c '^installed$' "$work/events")" = 1 ]
grep -q 'already installed' "$work/log"
# A stopped or not-yet-loaded runtime cannot silently relax a pinned
# prerequisite on resume. No reinstallation on retry or local web probes.
grep -qx 'Runtime before: 111' "$dir/RECOVER.txt"
for failure in running-core loaded-configuration; do
  if [ "$failure" = running-core ]; then TEST_STATE=stopped; else TEST_STATE=running; fi
  TEST_LOAD=not_loaded
  if resume --offline "$work/assets" "$targetpin"; then exit 1; fi
  grep -q "failed at $failure" "$work/log"
  grep -qx checking-services "$dir/phase"
done
TEST_STATE=running TEST_LOAD=loaded TEST_MEDIA=stopped
if resume --offline "$work/assets" "$targetpin"; then exit 1; fi
grep -q 'failed at homenet-media' "$work/log"
grep -qx checking-services "$dir/phase"
TEST_MEDIA=running
resume --offline "$work/assets" "$targetpin"
grep -qx verified "$dir/phase"
[ "$(grep -c '^installed$' "$work/events")" = 1 ]
TEST_STATE=stopped TEST_LOAD=not_loaded TEST_MEDIA=stopped
sh "$installer" "$@" > "$work/log" 2>&1
grep -q 'Core: stopped' "$work/log"
echo 'pre-upgrade running and loaded state survives interruption and resume'
# Same-version target and resume must check absent hooks as well as files.
hook="$work/root/usr/lib/opkg/info/homenet.postinst"
echo unexpected > "$hook"
if sh "$installer" "$@" > "$work/log" 2>&1; then echo "accepted unexpected hook";exit 1;fi
grep -q 'different installed files' "$work/log"
expect_refusal --offline "$work/assets" "$targetpin"
rm "$hook"
no_network
echo 'offline preparation, interrupted resume and idempotent recheck passed'

# Empty v4.7-style configuration snapshots pin four absences. When only
# Web was installed, the exact default in the verified Web IPK is allowed.
: > "$work/events"
MODE=offline_old
rm "$work/root/etc/config/homenet_web"
sh "$installer" "$@" --protect "$work/prepare" --previous "$backup" "$backup_pin" --prepare-only > "$work/log" 2>&1
dir=$(sed -n 's/^Recovery directory: //p' "$work/log")
pin=$(sed -n 's/^Resume SHA256: //p' "$work/log")
[ ! -e "$dir/config.sha256" ]
echo default > "$work/root/etc/config/homenet_web"
refuse_offline "$@" --resume "$dir" "$pin"
touch "$work/web-installed"
echo custom > "$work/root/etc/config/homenet_web"
refuse_offline "$@" --resume "$dir" "$pin"
grep -q 'live settings changed' "$work/log"
echo default > "$work/root/etc/config/homenet_web"
resume --offline "$work/assets" "$targetpin"
grep -qx verified "$dir/phase"
rm "$work/web-installed"
echo customized > "$work/root/etc/config/homenet_web"
no_network
echo 'empty snapshot and interrupted Web package default checks passed'

# A successful package manager exit and matching versions alone cannot
# finish the upgrade. Each selected component must actually be installed.
: > "$work/events"
MODE=offline_full
(
  # Only the opaque revision may be pinned. A withdrawn or changed exit
  # must not silently become the new baseline when resuming installation.
  : > "$cfg/ts-exit-boot"
  cat >"$work/mock-access" <<'EOF'
#!/bin/sh
[ "$1" = manage ] || exit 1
cat >/dev/null
echo fixture
EOF
  chmod 700 "$work/mock-access"
  mv "$work/bin/jsonfilter" "$work/bin/jsonfilter.saved"
  cat > "$work/bin/jsonfilter" <<'EOF'
#!/bin/sh
case "$2" in
  */access-status)
    case "$4" in
      '@.guard') echo armed ;;
      '@.advertised') echo true ;;
      '@.state') echo running ;;
      '@.revision') printf '%064d\n' "$EXIT_INDEX" ;;
    esac ;;
  *) exec "$FIXTURE/bin/jsonfilter.saved" "$@" ;;
esac
EOF
  chmod 700 "$work/bin/jsonfilter"
  export EXIT_INDEX=1
  sh "$installer" "$@" --protect "$work/prepare" --previous "$backup" "$backup_pin" --prepare-only > "$work/log" 2>&1
  dir=$(sed -n 's/^Recovery directory: //p' "$work/log")
  pin=$(sed -n 's/^Resume SHA256: //p' "$work/log")
  export EXIT_INDEX=2
  refuse_offline "$@" --resume "$dir" "$pin"
  grep -q 'original exit state' "$work/log"
  rm "$cfg/ts-exit-boot"
  refuse_offline "$@" --resume "$dir" "$pin"
  grep -q 'original exit state' "$work/log"
  mv "$work/bin/jsonfilter.saved" "$work/bin/jsonfilter"
)
sh "$installer" "$@" --protect "$work/prepare" --previous "$backup" "$backup_pin" --prepare-only > "$work/log" 2>&1
dir=$(sed -n 's/^Recovery directory: //p' "$work/log")
pin=$(sed -n 's/^Resume SHA256: //p' "$work/log")
installs=0
for pkg in homenet homenet-web luci-app-homenet homenet-access; do
  touch "$work/unpacked-$pkg"
  if resume --with-access --offline "$work/assets" "$targetpin"; then echo 'unconfigured component accepted'; exit 1; fi
  grep -q 'post-install verification failed at package-versions' "$work/log"
  grep -qx checking-services "$dir/phase"
  installs=$((installs+1))
  [ "$(grep -cx installed "$work/events")" = "$installs" ]
  rm "$work/unpacked-$pkg"
done
resume --with-access --offline "$work/assets" "$targetpin"
[ "$(grep -cx installed "$work/events")" = "$installs" ]
grep -qx verified "$dir/phase"
no_network
echo 'all four component install states and manual recovery without redundant writes passed'

: > "$work/events"
MODE=offline_minimal
sh "$installer" "$@" --no-luci > "$work/log" 2>&1
grep -qx installed "$work/events"
no_network
: > "$work/events"
MODE=offline_old
sh "$installer" "$@" --protect "$work/prepare" --previous "$backup" "$backup_pin" > "$work/log" 2>&1
grep -qx installed "$work/events"
no_network
echo 'offline minimal installation and protected upgrade passed'

: > "$work/events"
sh "$installer" --version v9.8.6 --offline "$work/old" "$oldpin" \
  --protect "$work/prepare" --previous "$backup" "$backup_pin" --prepare-only > "$work/log" 2>&1
dir=$(sed -n 's/^Recovery directory: //p' "$work/log")
pin=$(sed -n 's/^Resume SHA256: //p' "$work/log")
refuse_offline "$@" --resume "$dir" "$pin" --forward "$oldpin"
refuse_offline "$@" --resume "$dir" "$pin" --forward "$targetpin" --no-luci
sh "$installer" "$@" --resume "$dir" "$pin" --forward "$targetpin" > "$work/log" 2>&1
grep -qx installed "$work/events"
grep -qx verified "$dir/phase"
no_network
echo 'offline repair to strictly newer pinned release passed'

: > "$work/events"
for MODE in offline_dep tight newer blocked; do refuse_offline "$@"; done
echo 'MemAvailable: 24575 kB' > "$work/meminfo"
MODE=direct
refuse_offline "$@"
grep -q 'less than 24 MiB' "$work/log"
echo 'MemAvailable: 24576 kB' > "$work/meminfo"
refuse_offline "$@"
grep -q 'insufficient memory to stage' "$work/log"
echo 'MemAvailable: 65536 kB' > "$work/meminfo"
copy="$work/changed"
cp -R "$work/assets" "$copy"
file=homenet_9.8.7-1_x86_64.ipk
rm "$copy/$file"
refuse_offline --version v9.8.7 --offline "$copy" "$targetpin"
ln -s "$work/assets/$file" "$copy/$file"
refuse_offline --version v9.8.7 --offline "$copy" "$targetpin"
rm "$copy/$file"
echo broken > "$copy/$file"
refuse_offline --version v9.8.7 --offline "$copy" "$targetpin"
for edit in 's/x86_64/other/' 's/9.8.7-1/9.8.6-1/' 's/Package: homenet/Package: other/'; do
  rewrite_ipk "$file" "$edit" "$copy/$file"
  (cd "$copy" && sha256sum *.ipk > sha256sums)
  changed=$(sha256sum "$copy/sha256sums")
  refuse_offline --version v9.8.7 --offline "$copy" "${changed%% *}"
  grep -q 'offline metadata' "$work/log"
done
echo 'offline dependency, resource, version, integrity and metadata guards passed'

# A pinned 4.7 core must not be used with a post-upgrade exit flag. The
# feature check is scoped to exit_groups, not sensitive or front groups.
(
  older=$work/older
  MODE=core_only
  mkdir -m 700 "$older"
  rewrite_ipk "$file" 's/9.8.7-1/4.7.0-1/' "$older/homenet_4.7.0-1_x86_64.ipk"
  cp "$backup/RECOVER.txt" "$backup/config.sha256" "$backup/config.tgz" "$older/"
  (cd "$older" && sha256sum homenet_*.ipk RECOVER.txt config.sha256 config.tgz > sha256sums)
  older_pin=$(sha256sum "$older/sha256sums")
  older_pin=${older_pin%% *}
  sh "$installer" --check-rollback "$older" "$older_pin" > "$work/log" 2>&1
  grep -q 'different version' "$work/log"
  cat > "$work/bin/jsonfilter" <<'EOF'
#!/bin/sh
[ "$1" = -i ] && [ "$2" = "$FIXTURE/root/etc/homenet/intent.json" ] || exit 1
case "$4" in
  '@.schema_version') echo 1 ;;
  '@.exit_groups[*].fast_recovery') grep -q exit_groups "$2" && echo false ;;
  *) exit 1 ;;
esac
EOF
  echo '{"exit_groups":[{"fast_recovery":false}]}' > "$cfg/intent.json"
  refuse_offline --check-rollback "$older" "$older_pin"
  grep -q 'older core cannot read exit_groups.fast_recovery' "$work/log"
  # Two-digit minors are not members of the 4.0 through 4.7 range.
  newer=$work/newer-core
  mkdir -m 700 "$newer"
  rewrite_ipk "$file" 's/9.8.7-1/4.10.0-1/' "$newer/homenet_4.10.0-1_x86_64.ipk"
  cp "$older/RECOVER.txt" "$older/config.sha256" "$older/config.tgz" "$newer/"
  (cd "$newer" && sha256sum homenet_*.ipk RECOVER.txt config.sha256 config.tgz > sha256sums)
  newer_pin=$(sha256sum "$newer/sha256sums")
  refuse_offline --check-rollback "$newer" "${newer_pin%% *}"
  grep -q 'configuration or credentials differ' "$work/log"
  echo '{"front_groups":[{"fast_recovery":true}]}' > "$cfg/intent.json"
  refuse_offline --check-rollback "$older" "$older_pin"
  grep -q 'configuration or credentials differ' "$work/log"
  rm "$cfg/intent.json"
)
echo 'older core rollback schema warning is specific to named exits'

# A diagnostic must never enter the package/download path, even after failure.
cat > "$work/bin/opkg" <<'EOF'
#!/bin/sh
[ "$*" = 'status homenet' ] || { touch "$FIXTURE/unexpected"; exit 1; }
printf '%s\n' 'Version: 9.8.7-1' 'Status: install ok installed'
EOF
cat > "$work/bin/uci" <<'EOF'
#!/bin/sh
echo 0
EOF
cat > "$work/bin/ubus" <<'EOF'
#!/bin/sh
case "$3" in
  status) echo status ;;
  network_review) echo "$4" >> "$FIXTURE/requests"; echo review ;;
  *) touch "$FIXTURE/unexpected"; exit 1 ;;
esac
EOF
cat > "$work/bin/jsonfilter" <<'EOF'
#!/bin/sh
cat >/dev/null
case "$2" in
  '@.homenet_version') echo '9.8.7-1' ;;
  '@.runtime.state') echo running ;;
  '@.config.loaded_state') echo "$LOADED" ;;
  '@.ok') echo true ;;
  '@.dns.result') echo "$DNS_RESULT" ;;
  '@.http') echo "$HTTP_RESULT" ;;
  *) exit 1 ;;
esac
EOF
cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
touch "$FIXTURE/unexpected"
exit 1
EOF
export LOADED=loaded DNS_RESULT=resolved HTTP_RESULT=204
sh "$installer" --check-only > "$work/log"
grep -q 'not requested' "$work/log"
if sh "$installer" --check-only --version latest >/dev/null 2>&1; then exit 1; fi
if LOADED=unknown sh "$installer" --check-only --check-network > "$work/log"; then exit 1; fi
[ ! -e "$work/requests" ]
sh "$installer" --check-only --check-network > "$work/log"
grep -q 'HTTP 204' "$work/log"
if HTTP_RESULT=403 sh "$installer" --check-only --check-network > "$work/log"; then exit 1; fi
grep -q 'DNS: resolved' "$work/log"
if DNS_RESULT=no_answer sh "$installer" --check-only --check-network > "$work/log"; then exit 1; fi
grep -q 'DNS: not confirmed' "$work/log"
grep -q 'HTTP 204' "$work/log"
[ "$(wc -l < "$work/requests")" -eq 6 ] && [ ! -e "$work/unexpected" ] || exit 1
echo 'standalone checks: explicit network opt-in and independent DNS and HTTPS results passed'
