#!/usr/bin/env bash
# PR-G2 step-3 final gates (blueprint 1.3). Every gate fails hard; no gate is
# skipped or relaxed. Run on an Ubuntu runner with Go 1.24 and python3.
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
TMP="${RUNNER_TEMP:-$(mktemp -d)}"
mkdir -p "$TMP"

# T-C V2-3: plan A size gate (hard limit 5.5 MiB = 5767168 B, trigger #1
# warning line 5.25 MiB = 5505024 B, warning only), built with the same
# -trimpath -buildvcs=false flags as SIZE_BASE and the IPK binaries.
echo "== gate 1: stripped dual-arch build, plan A limit 5.5 MiB (trigger #1 warning 5.25 MiB)"
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o ./homenet-amd64 ./cmd/homenet
CGO_ENABLED=0 GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-s -w" -o ./homenet-arm64 ./cmd/homenet
for bin in ./homenet-amd64 ./homenet-arm64; do
  sz=$(stat -c%s "$bin")
  echo "$bin stripped size: $sz bytes"
  [ "$sz" -le 5767168 ] || { echo "FAIL: $bin exceeds the plan A hard limit 5767168 B (5.5 MiB)"; exit 1; }
  [ "$sz" -le 5505024 ] || echo "::warning::WARN: $bin stripped $sz B exceeds trigger #1 line 5505024 B"
done

echo "== gate 2: Go vs the frozen 102-case golden corpus (byte identical)"
# PR-G4 C5: the live python-vs-binary dual run is gone (the binary keeps only
# 3 __engine subcommands; python is deleted in the next commit).
# PR-G4 (ruling C4-a.2): the same 102 cases against the python output frozen
# in internal/policy/testdata/engine-golden.json, both through policy.RunEngine
# (policy test binary) and through the real binary's __engine.
go test -c -o "$TMP/policy.test" ./internal/policy
python3 tests/engine_parity.py --go-test-binary "$TMP/policy.test" --workdir "$TMP/parity-golden" \
  --golden internal/policy/testdata/engine-golden.json
# PR-G4 C5 (ruling C4-e): the binary's __engine keeps only safe-restore /
# create-snapshot / check-space; those cases run through the real binary and
# the other frozen cases through the policy test dispatcher (102 in total).
python3 tests/engine_parity.py --go-binary "$ROOT/homenet-amd64" --go-test-binary "$TMP/policy.test" \
  --workdir "$TMP/parity-golden-bin" --golden internal/policy/testdata/engine-golden.json

echo "== gate 3: former importlib files + test_transaction_atomicity.py against the Go binary"
# PR-G4 C5: the python engine is gone, so the HOMENET_ENGINE=python|go dual
# run collapses to one run; T-A tests drive the Go binary through
# tests/helpers/homenet_bin.py and no case is excluded.
FILES="tests/test_anytls_support.py tests/test_openclash_policy.py tests/test_hardening_blind_spots.py tests/test_gist_landing_mode.py tests/test_owrt_compat_fixes.py tests/test_p1_runtime.py tests/test_pull_vps.py tests/test_router_fusion.py tests/test_selfhost_failclosed.py tests/test_transaction_atomicity.py"
mkdir -p "$TMP/dual"
for f in $FILES; do
  echo "--- $f"
  HOMENET_GO_BINARY="$ROOT/homenet-amd64" python3 "$f" > "$TMP/dual/go-$(basename "$f").log" 2>&1 \
    || { echo "FAIL: $f"; tail -n 80 "$TMP/dual/go-$(basename "$f").log"; exit 1; }
  tail -n 3 "$TMP/dual/go-$(basename "$f").log"
done

echo "== gate 4: mihomo -t v1.19.2 and v1.19.34 on the rendered config"
FIX="$TMP/mihomo"
mkdir -p "$FIX/sec_providers" "$FIX/config"
U1=11111111; U2=2222; U3=4333; U4=8444; U5=555555555555
SECRETS="$FIX/sec_providers/secrets.yaml"
{
  echo 'controller_secret: "G2FinalStrongSecret123456"'
  echo 'controller_bind: "127.0.0.1:9090"'
  echo 'proxy_bind: "127.0.0.1"'
  echo 'subscriptions:'
  echo '  primary: "https://primary.example.invalid/sub"'
  echo 'vps_nodes:'
  echo '  - name: "LAX"'
  echo '    region: "US"'
  echo '    server: "198.51.100.10"'
  echo '    port: "443"'
  echo "    uuid: \"${U1}-${U2}-${U3}-${U4}-${U5}\""
  echo '    sni: "www.microsoft.com"'
  echo "    public_key: \"$(printf 'A%.0s' $(seq 1 43))\""
  echo '    short_id: "01234567"'
} > "$SECRETS"
chmod 600 "$SECRETS"
CFG="$FIX/config/rendered.yaml"
# PR-G4 C5: Go render source (real sync in this private OPENCLASH_DIR).
OPENCLASH_DIR="$FIX" SECRETS_FILE="$SECRETS" BACKUP_DIR="$FIX/backups" CORE_BIN="$FIX/no-core" \
  MAIN_TPL="$ROOT/openclash/OpenClash-v3.1.2-Final.example.yaml" "$ROOT/homenet-amd64" sync
GEN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["generation_id"])' "$FIX/sec_providers/.staging/active-generation.json")
cp "$FIX/sec_providers/.staging/generations/$GEN/OpenClash-v3.1.2-Final.yaml" "$CFG"
cp "$FIX/sec_providers/.staging/generations/$GEN/landing_nodes.yaml" "$FIX/sec_providers/landing_nodes.yaml"
test -s "$CFG"
for ver in v1.19.2 v1.19.34; do
  bin="$TMP/mihomo-$ver"
  curl -fsSL --retry 3 -o "$bin.gz" \
    "https://github.com/MetaCubeX/mihomo/releases/download/$ver/mihomo-linux-amd64-$ver.gz"
  gzip -dc "$bin.gz" > "$bin"
  chmod 755 "$bin"
  "$bin" -v
done
# The rendered.yaml -t runs below, once the synthetic geodata exists, so it
# is offline even if the template gains a GEOIP / GEOSITE rule (review P2).
# PR-V2-3: v4 compiler output on both cores (synthetic fixtures written by
# internal/compiler TestWriteCoreCheckFixtures). v1.19.2 has no trojan /
# anytls inbound and no anytls outbound: those configs must be refused by
# the compiler for a v1.19.2 core (*.v1.19.2 verdict) and pass -t on v1.19.34.
V4FIX="$TMP/v4core"
mkdir -p "$V4FIX/rule_provider"
HOMENET_CORE_FIXTURE_DIR="$V4FIX/cfg" go test -count=1 -run '^TestWriteCoreCheckFixtures$' ./internal/compiler
# T-FLAKE-2: mihomo -t used to download GeoSite.dat at run time (an
# occasionally truncated download failed GEOSITE,paypal@cn). The fixture
# test writes a synthetic minimal GeoSite.dat (CN + every static GEOSITE
# list/attribute); placed in the -d home it is loaded and verified by both
# cores, so the GEOSITE rule is still really parsed and nothing is fetched.
mv "$V4FIX/cfg/GeoSite.dat" "$V4FIX/GeoSite.dat"
test -s "$V4FIX/GeoSite.dat"
# HY2-F1: portable-*.yaml carry GEOIP,CN without geodata-mode, so both cores
# open the MaxMind DB of the -d home (Country.mmdb / geoip.db /
# geoip.metadb, default geoip.metadb) and download one when it is missing or
# invalid. The fixture test writes a synthetic minimal geoip.metadb
# (Meta-geoip0, only cn); placed next to GeoSite.dat it is opened and
# verified, so GEOIP,CN is still really parsed and nothing is fetched.
mv "$V4FIX/cfg/geoip.metadb" "$V4FIX/geoip.metadb"
test -s "$V4FIX/geoip.metadb"
for f in "$V4FIX"/cfg/portable-*.yaml; do
  grep -q '^  - "GEOIP,CN,' "$f" || { echo "FAIL: $(basename "$f") lost its GEOIP,CN rule"; exit 1; }
done
# Every config stays on the MMDB loader (no geodata-mode true / "true" /
# 'true' / yes / on, any case or indentation), so the synthetic geoip.metadb
# is the GeoIP database each -t opens.
GDRE="^[[:space:]]*[\"']?geodata-mode[\"']?[[:space:]]*:[[:space:]]*[\"']?(true|yes|on)[\"']?[[:space:]]*(#.*)?$"
if grep -Eil "$GDRE" "$V4FIX"/cfg/*.yaml "$CFG"; then echo "FAIL: a config enables geodata-mode"; exit 1; fi
# self-check of the pattern on its own spellings (positive and negative)
for v in 'geodata-mode: true' 'geodata-mode: "true"' "geodata-mode: 'true'" 'geodata-mode: yes' 'geodata-mode: On' '  "geodata-mode": TRUE'; do
  printf '%s\n' "$v" | grep -Eiq "$GDRE" || { echo "FAIL: geodata-mode guard misses: $v"; exit 1; }
done
for v in 'geodata-mode: false' 'geodata-mode: "false"' '# geodata-mode: true' 'geodata-mode-x: true'; do
  if printf '%s\n' "$v" | grep -Eiq "$GDRE"; then echo "FAIL: geodata-mode guard false positive: $v"; exit 1; fi
done
# rendered.yaml -t on both cores with the same synthetic databases in its -d
# home: nothing is fetched and the databases stay byte-identical.
cp "$V4FIX/GeoSite.dat" "$V4FIX/geoip.metadb" "$FIX/"
RSUMS=$(cd "$FIX" && sha256sum GeoSite.dat geoip.metadb)
for ver in v1.19.2 v1.19.34; do
  "$TMP/mihomo-$ver" -t -d "$FIX" -f "$CFG" > "$FIX/t-$ver.log" 2>&1 || { tail -n 15 "$FIX/t-$ver.log"; echo "FAIL: mihomo $ver -t rendered.yaml"; exit 1; }
  tail -n 2 "$FIX/t-$ver.log"
  # HY2-F1: no -t of this gate may fetch anything (see dlguard below).
  if grep -Eiq 'download' "$FIX/t-$ver.log"; then tail -n 15 "$FIX/t-$ver.log"; echo "FAIL: mihomo $ver -t rendered.yaml attempted a download"; exit 1; fi
  [ "$(cd "$FIX" && sha256sum GeoSite.dat geoip.metadb)" = "$RSUMS" ] || { echo "FAIL: synthetic geodata changed during -t rendered.yaml"; exit 1; }
done
grep -q '^  - "GEOSITE,paypal@cn,DIRECT"$' "$V4FIX/cfg/v4-plain-base.yaml" \
  || { echo "FAIL: v4-plain-base.yaml lost its GEOSITE rule"; exit 1; }
for f in v4-plain-base v4-inbound-base; do
  grep -q '^    type: hysteria2$' "$V4FIX/cfg/$f.yaml" || { echo "FAIL: $f.yaml has no hysteria2 self node"; exit 1; }
  if grep -Eq 'skip-cert-verify|obfs' "$V4FIX/cfg/$f.yaml"; then echo "FAIL: $f.yaml carries skip-cert-verify/obfs"; exit 1; fi
done
for f in v4-plain-base v4-inbound-base v4-selfhosted-base v4-wstls-base; do
  grep -qx 'accepted' "$V4FIX/cfg/$f.v1.19.2" || { echo "FAIL: $f must be accepted for v1.19.2"; exit 1; }
done
# B2: the pure self-hosted config has no subscription provider or group.
grep -qx 'proxy-providers: {}' "$V4FIX/cfg/v4-selfhosted-base.yaml" || { echo "FAIL: v4-selfhosted-base.yaml must have an empty proxy-providers map"; exit 1; }
if grep -Eq 'sub_|✈️ S-|标准前置|全局FALLBACK' "$V4FIX/cfg/v4-selfhosted-base.yaml"; then echo "FAIL: v4-selfhosted-base.yaml carries a subscription group"; exit 1; fi
# v1.3 B2: vless-ws-tls behind a CDN: ws on both cores, xhttp gated to
# v1.19.34 (no xhttp-opts before mihomo v1.19.22); never skip-cert-verify.
grep -q '^    network: ws$' "$V4FIX/cfg/v4-wstls-base.yaml" && grep -q '^    ws-opts:$' "$V4FIX/cfg/v4-wstls-base.yaml" || { echo "FAIL: v4-wstls-base.yaml has no ws vless node"; exit 1; }
grep -q '^    xhttp-opts:$' "$V4FIX/cfg/v4-wstls-xhttp.yaml" || { echo "FAIL: v4-wstls-xhttp.yaml has no xhttp vless node"; exit 1; }
if grep -q 'skip-cert-verify' "$V4FIX/cfg/v4-wstls-base.yaml" "$V4FIX/cfg/v4-wstls-xhttp.yaml"; then echo "FAIL: vless-ws-tls carries skip-cert-verify"; exit 1; fi
# v1.3 B3: ca_sha256 is the TLS `fingerprint` (pin of a presented chain
# certificate; chain + SNI checked on a CA match only from mihomo v1.19.20):
# the key parses on both cores, the compiler gates it to v1.19.34.
grep -Eq '^    fingerprint: "[0-9a-f]{64}"$' "$V4FIX/cfg/v4-capin.yaml" || { echo "FAIL: v4-capin.yaml has no CA fingerprint"; exit 1; }
if grep -q 'skip-cert-verify' "$V4FIX/cfg/v4-capin.yaml"; then echo "FAIL: v4-capin.yaml carries skip-cert-verify"; exit 1; fi
for f in v4-plain v4-inbound-full v4-wstls-xhttp v4-capin; do
  grep -q '^refused:.*core_version' "$V4FIX/cfg/$f.v1.19.2" || { echo "FAIL: $f must be refused for v1.19.2"; exit 1; }
  echo "$f on v1.19.2: $(cat "$V4FIX/cfg/$f.v1.19.2") (compiler refusal, as required)"
done
GEODB="GeoSite.dat geoip.metadb"
geosums() { (cd "$V4FIX" && sha256sum $GEODB); }
GEOSUMS=$(geosums)
# HY2-F1 / review P2-1: any download attempt of any geodata (mihomo logs
# "Can't find <db>, start download", "<db> invalid, remove and download",
# "can't download <db>", "Download <db> finish") fails the gate, whatever the
# -t verdict; the synthetic databases must be byte-identical after each run.
DLRE='download'
dlguard() { # dlguard <log> <what>
  if grep -Eiq "$DLRE" "$1"; then tail -n 15 "$1"; echo "FAIL: $2 attempted a download"; exit 1; fi
}
v4t() {
  echo "--- mihomo $1 -t $2"
  "$TMP/mihomo-$1" -t -d "$V4FIX" -f "$V4FIX/cfg/$2" > "$V4FIX/t.log" 2>&1 || { tail -n 15 "$V4FIX/t.log"; echo "FAIL: mihomo $1 -t $2"; exit 1; }
  tail -n 2 "$V4FIX/t.log"
  dlguard "$V4FIX/t.log" "mihomo $1 -t $2"
  [ "$(geosums)" = "$GEOSUMS" ] || { echo "FAIL: synthetic geodata changed during -t $2"; geosums; exit 1; }
}
# Negative controls, each on a scratch -d home. The scratch copy of the
# config (fixtures untouched) points geox-url at a closed local port, so a
# control never fetches anything even on a networked runner: mihomo logs the
# download attempt, the fetch is refused and -t fails deterministically.
negt() { # negt <ver> <cfg> <label> -> the -t log in $NEG/t.log, rc in $negrc
  negrc=0
  { cat "$V4FIX/cfg/$2"; printf 'geox-url:\n  geoip: "http://127.0.0.1:9/GeoIP.dat"\n  mmdb: "http://127.0.0.1:9/geoip.metadb"\n  geosite: "http://127.0.0.1:9/GeoSite.dat"\n'; } > "$NEG/neg.yaml"
  "$TMP/mihomo-$1" -t -d "$NEG" -f "$NEG/neg.yaml" > "$NEG/t.log" 2>&1 || negrc=$?
  echo "negative control $3 ($1, $2): rc=$negrc, download lines=$(grep -Eic "$DLRE" "$NEG/t.log" || true)"
  grep -Eiq "$DLRE" "$NEG/t.log" || { tail -n 15 "$NEG/t.log"; echo "FAIL: negative control $3 not flagged by the download guard"; exit 1; }
  [ "$negrc" -ne 0 ] || { tail -n 15 "$NEG/t.log"; echo "FAIL: negative control $3: -t passed"; exit 1; }
}
for ver in v1.19.2 v1.19.34; do
  NEG="$TMP/v4neg-$ver"
  # (a) no GeoIP database: mihomo must try to download one (guard fires).
  rm -rf "$NEG"; mkdir -p "$NEG"; cp "$V4FIX/GeoSite.dat" "$NEG/"
  negt "$ver" portable-ss2022.yaml no-geoip
  # (b) garbage GeoIP database: rejected ("MMDB invalid, remove and
  # download"), -t fails.
  rm -rf "$NEG"; mkdir -p "$NEG"; cp "$V4FIX/GeoSite.dat" "$NEG/"
  head -c 4096 /dev/urandom > "$NEG/geoip.metadb"
  negt "$ver" portable-ss2022.yaml garbage-geoip
  # (c) garbage GeoSite.dat (T-FLAKE-2 control): rejected, -t fails.
  rm -rf "$NEG"; mkdir -p "$NEG"; cp "$V4FIX/geoip.metadb" "$NEG/"
  head -c 4096 /dev/urandom > "$NEG/GeoSite.dat"
  negt "$ver" v4-plain-base.yaml garbage-geosite
  rm -rf "$NEG"
done
# portable-anytls.yaml is v1.19.34 only (no anytls outbound on v1.19.2).
for cfg in v4-plain-base.yaml v4-selfhosted-base.yaml v4-wstls-base.yaml v4-capin.yaml v4-inbound-base.yaml portable-ss2022.yaml portable-vless_reality.yaml portable-trojan.yaml; do
  v4t v1.19.2 "$cfg"
done
for cfg in v4-plain.yaml v4-plain-base.yaml v4-selfhosted-base.yaml v4-wstls-base.yaml v4-wstls-xhttp.yaml v4-capin.yaml v4-inbound-base.yaml v4-inbound-full.yaml portable-ss2022.yaml portable-vless_reality.yaml portable-trojan.yaml portable-anytls.yaml; do
  v4t v1.19.34 "$cfg"
done

echo "== gate 5: native Go sync --dry-run maxrss <= 48 MiB"
SFIX="$TMP/sync"
mkdir -p "$SFIX/oc/sec_providers" "$SFIX/oc/config" "$SFIX/backups"
SSECRETS="$SFIX/oc/sec_providers/secrets.yaml"
{
  echo 'controller_secret: "G2FinalStrongSecret123456"'
  echo 'controller_bind: "127.0.0.1:9090"'
  echo 'proxy_bind: "127.0.0.1"'
  echo 'subscriptions:'
  echo '  primary: "https://primary.example.invalid/sub"'
  echo 'vps_nodes:'
  echo '  - name: "LAX"'
  echo '    region: "US"'
  echo '    server: "198.51.100.11"'
  echo '    port: "443"'
  echo "    uuid: \"${U1}-${U2}-${U3}-${U4}-${U5}\""
  echo '    sni: "www.microsoft.com"'
  echo "    public_key: \"$(printf 'A%.0s' $(seq 1 43))\""
  echo '    short_id: "01234567"'
} > "$SSECRETS"
chmod 600 "$SSECRETS"
export OPENCLASH_DIR="$SFIX/oc" BACKUP_DIR="$SFIX/backups"
export MAIN_TPL="$ROOT/openclash/OpenClash-v3.1.2-Final.example.yaml"
export SECRETS_FILE="$SSECRETS" HOMENET_SHARE_DIR="$ROOT"
# PR-G4 C5: the bash homenet + HOMENET_ENGINE=go seam is gone; the native
# binary is measured directly.
/usr/bin/time -f '%M' -o "$SFIX/rss.txt" "$ROOT/homenet-amd64" sync --dry-run > "$SFIX/out.txt" 2> "$SFIX/err.txt" \
  || { echo "FAIL: sync --dry-run"; cat "$SFIX/err.txt"; exit 1; }
maxrss=$(tail -n 1 "$SFIX/rss.txt")
echo "sync --dry-run maxrss = ${maxrss} KB"
[ "$maxrss" -le 49152 ] || { echo "FAIL: maxrss ${maxrss} KB > 48 MiB"; exit 1; }

echo "== gate 6: IPKs - homenet per arch <=2.5 MiB (packaging/homenet/build-ipk.sh), luci-app-homenet builds"
WORK="$TMP/ipk"
mkdir -p "$WORK"
# PR-G4 P2: build the real package; the version is read from build-ipk.sh,
# never hard-coded here.
PKG_VER=$(sed -n 's/^PKG_VERSION=//p' packaging/homenet/build-ipk.sh)
PKG_REL=$(sed -n 's/^PKG_RELEASE=//p' packaging/homenet/build-ipk.sh)
[ -n "$PKG_VER" ] && [ -n "$PKG_REL" ] || { echo "FAIL: cannot read homenet version from build-ipk.sh"; exit 1; }
build_ipk() {
  pkgarch="$1"; bin="$2"
  sh packaging/homenet/build-ipk.sh "$pkgarch" "$bin" "$WORK"
  ipk="$WORK/homenet_${PKG_VER}-${PKG_REL}_${pkgarch}.ipk"
  [ -f "$ipk" ] || { echo "FAIL: $ipk was not built"; exit 1; }
  sz=$(stat -c%s "$ipk")
  echo "$(basename "$ipk") size: $sz bytes"
  [ "$sz" -le 2621440 ] || { echo "FAIL: $(basename "$ipk") exceeds 2.5 MiB"; exit 1; }
}
build_ipk aarch64_cortex-a53 "$ROOT/homenet-arm64"
build_ipk x86_64 "$ROOT/homenet-amd64"
mkdir -p "$TMP/luci-dist"
sh luci-app-homenet/build-ipk.sh "$TMP/luci-dist"
ls -l "$TMP/luci-dist" "$WORK"/*.ipk
echo "ALL G2 FINAL GATES PASSED"
