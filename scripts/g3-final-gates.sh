#!/usr/bin/env bash
# PR-G3 S3-5 final gates (blueprint §1.3, rulings C2.4 / C2.9). Every gate
# fails hard; nothing is skipped or relaxed. Run on an Ubuntu runner with
# Go 1.24. The G2 gates (scripts/g2-final-gates.sh) stay unchanged.
set -euo pipefail

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
TMP="${RUNNER_TEMP:-$(mktemp -d)}/g3-final"
rm -rf "$TMP"
mkdir -p "$TMP"
PKG="$ROOT/packaging/homenet"
SHARE_PREFIX="usr/share/homenet/"
DOC_PREFIX="usr/share/doc/homenet/"

echo "== gate 1: blueprint §1.3 stripped static build, both arches, plan A limit 5.5 MiB (warning line 5619896 B)" # T-C V2-3, v1.3 B1, v1.4 S1
VERSION="$(git describe --always --dirty 2>/dev/null || echo unknown)"
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOAMD64=v1 go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.version=$VERSION" -o "$TMP/homenet-$arch" ./cmd/homenet
done
for arch in amd64 arm64; do
  bin="$TMP/homenet-$arch"
  sz=$(stat -c%s "$bin")
  echo "linux/$arch stripped size: $sz bytes ($(awk -v s="$sz" 'BEGIN{printf "%.2f", s/1048576}') MiB)"
  [ "$sz" -le 5767168 ] || { echo "FAIL: linux/$arch stripped binary exceeds the plan A hard limit 5767168 B (5.5 MiB)"; exit 1; } # T-C V2-3
  [ "$sz" -le 5619896 ] || echo "::warning::WARN: linux/$arch stripped $sz B exceeds the v1.4 Stage 1 warn line 5619896 B"
  file "$bin" | tee "$TMP/file-$arch.txt"
  grep -q 'statically linked' "$TMP/file-$arch.txt" || { echo "FAIL: linux/$arch not statically linked"; exit 1; }
  go version -m "$bin" | grep -q 'CGO_ENABLED=0' || { echo "FAIL: linux/$arch not CGO_ENABLED=0"; exit 1; }
done

echo "== gate 2: packaging/homenet Makefile install list == build-ipk.sh MANIFEST"
sh "$PKG/build-ipk.sh" --manifest > "$TMP/manifest.txt"
cat "$TMP/manifest.txt"
# Manifest rows normalised to "<mode> <dest> <Makefile source>": the binary
# comes from bin/$(HOMENET_ARCH)/homenet, every share file from
# share/<repo path>, and its destination must be usr/share/homenet/<repo path>.
awk '{
  if ($3 == "@BINARY@") src = "bin/$(HOMENET_ARCH)/homenet"; else src = "share/" $3
  print $1, $2, src
}' "$TMP/manifest.txt" | LC_ALL=C sort > "$TMP/manifest-norm.txt"
grep -E '^[[:space:]]+\$\(INSTALL_(BIN|DATA)\)' "$PKG/Makefile" | awk '{
  mode = ($1 == "$(INSTALL_BIN)") ? "0755" : "0644"
  src = $2; sub(/^\$\(PKG_BUILD_DIR\)\//, "", src)
  dst = $3; sub(/^\$\(1\)\//, "", dst)
  print mode, dst, src
}' | LC_ALL=C sort > "$TMP/makefile-norm.txt"
diff -u "$TMP/manifest-norm.txt" "$TMP/makefile-norm.txt" || { echo "FAIL: Makefile install rules differ from MANIFEST"; exit 1; }
KEEPD_DST="lib/upgrade/keep.d/homenet"
KEEPD_SRC="packaging/homenet/keep.d/homenet"
while read -r _mode dst src; do
  [ "$src" = "@BINARY@" ] && continue
  # V2-1: the single sysupgrade keep list is the only entry outside the share prefix.
  if [ "$dst" = "$KEEPD_DST" ]; then
    [ "$src" = "$KEEPD_SRC" ] || { echo "FAIL: $KEEPD_DST must come from $KEEPD_SRC, got $src"; exit 1; }
    continue
  fi
  # Notices: exactly the two repository-root licence files, under the doc prefix.
  case "$src" in
    LICENSE|THIRD_PARTY_NOTICES.md)
      [ "$dst" = "$DOC_PREFIX$src" ] || { echo "FAIL: $src must install at $DOC_PREFIX$src, got $dst"; exit 1; }
      continue ;;
  esac
  [ "$dst" = "$SHARE_PREFIX$src" ] || { echo "FAIL: $src must install at $SHARE_PREFIX$src, got $dst"; exit 1; }
done < "$TMP/manifest.txt"
for n in LICENSE THIRD_PARTY_NOTICES.md; do
  [ "$(awk -v d="$DOC_PREFIX$n" '$2 == d' "$TMP/manifest.txt" | wc -l)" -eq 1 ] || { echo "FAIL: MANIFEST must ship /$DOC_PREFIX$n exactly once"; exit 1; }
done
mk_dep=$(sed -n 's/^[[:space:]]*DEPENDS:=//p' "$PKG/Makefile" | head -n 1 | sed 's/+//g; s/^[[:space:]]*//; s/[[:space:]]*$//; s/[[:space:]]\{1,\}/, /g')
sh_dep=$(sh "$PKG/build-ipk.sh" --depends)
echo "Makefile DEPENDS -> '$mk_dep'; build-ipk.sh Depends -> '$sh_dep'"
[ "$mk_dep" = "$sh_dep" ] || { echo "FAIL: DEPENDS differ between Makefile and build-ipk.sh"; exit 1; }

echo "== gate 3: homenet IPK per arch: <=2.5 MiB, payload == MANIFEST, sha256 == repo originals (incl. /usr/share/doc/homenet notices)"
build_and_check() {
  pkgarch="$1"; bin="$2"
  out="$TMP/ipk-$pkgarch"
  sh "$PKG/build-ipk.sh" "$pkgarch" "$bin" "$out"
  ipk="$out/homenet_1.0.0-35_${pkgarch}.ipk"
  sz=$(stat -c%s "$ipk")
  echo "homenet_1.0.0-35_${pkgarch}.ipk size: $sz bytes ($(awk -v s="$sz" 'BEGIN{printf "%.2f", s/1048576}') MiB)"
  [ "$sz" -le 2621440 ] || { echo "FAIL: $pkgarch IPK exceeds 2.5 MiB"; exit 1; }
  x="$out/x"; mkdir -p "$x/outer" "$x/root" "$x/ctrl"
  tar -xzf "$ipk" -C "$x/outer"
  tar -xzf "$x/outer/control.tar.gz" -C "$x/ctrl"
  tar -xzf "$x/outer/data.tar.gz" -C "$x/root"
  cat "$x/ctrl/control"
  grep -qx "Architecture: $pkgarch" "$x/ctrl/control" || { echo "FAIL: $pkgarch control Architecture"; exit 1; }
  grep -qx "Depends: $sh_dep" "$x/ctrl/control" || { echo "FAIL: $pkgarch control Depends"; exit 1; }
  got=$(cd "$x/root" && find . \( -type f -o -type l \) | sed 's#^\./##' | LC_ALL=C sort)
  want=$(awk '{print $2}' "$TMP/manifest.txt" | LC_ALL=C sort)
  [ "$got" = "$want" ] || { echo "FAIL: $pkgarch payload differs from MANIFEST"; echo "$got"; exit 1; }
  while read -r mode dst src; do
    if [ "$src" = "@BINARY@" ]; then ref="$bin"; else ref="$ROOT/$src"; fi
    a=$(sha256sum "$x/root/$dst" | awk '{print $1}')
    b=$(sha256sum "$ref" | awk '{print $1}')
    m=$(stat -c '%a' "$x/root/$dst")
    if [ "$a" = "$b" ]; then verdict=SHA256_MATCH; else verdict=SHA256_MISMATCH; fi
    printf '%s  /%s  mode=%s  %s\n' "$a" "$dst" "$m" "$verdict"
    [ "$a" = "$b" ] || { echo "FAIL: /$dst sha256 differs from $src"; exit 1; }
    [ "0$m" = "$mode" ] || { echo "FAIL: /$dst mode $m, want $mode"; exit 1; }
  done < "$TMP/manifest.txt"
  [ "$(cat "$x/root/$KEEPD_DST")" = "/etc/homenet/" ] && [ "$(wc -l < "$x/root/$KEEPD_DST")" -eq 1 ] \
    || { echo "FAIL: $pkgarch /$KEEPD_DST must contain exactly /etc/homenet/"; exit 1; }
  # notices: present, non-empty, byte-identical to the repository root files
  # (the sha256 loop above already compared them; this names the requirement).
  for n in LICENSE THIRD_PARTY_NOTICES.md; do
    [ -s "$x/root/$DOC_PREFIX$n" ] && cmp -s "$x/root/$DOC_PREFIX$n" "$ROOT/$n" \
      || { echo "FAIL: $pkgarch /$DOC_PREFIX$n missing or differs from $n"; exit 1; }
  done
}
build_and_check aarch64_cortex-a53 "$TMP/homenet-arm64"
build_and_check x86_64 "$TMP/homenet-amd64"
# parameterised PKGARCH (blueprint §1.3 cross matrix)
build_and_check aarch64_generic "$TMP/homenet-arm64"
build_and_check aarch64_cortex-a53_neon-vfpv4 "$TMP/homenet-arm64" # v1.4.1: OpenWrt 23.05 IPQ53xx (e.g. some GL.iNet models)

echo "== gate 4: installed x86_64 payload renders from the /usr/share/homenet layout (native sync --dry-run, no MAIN_TPL)"
IROOT="$TMP/ipk-x86_64/x/root"
SFIX="$TMP/sync-share"
mkdir -p "$SFIX/oc/sec_providers" "$SFIX/oc/config" "$SFIX/backups"
U1=11111111; U2=2222; U3=4333; U4=8444; U5=555555555555
{
  echo 'controller_secret: "G3FinalStrongSecret123456"'
  echo 'controller_bind: "127.0.0.1:9090"'
  echo 'proxy_bind: "127.0.0.1"'
  echo 'subscriptions:'
  echo '  primary: "https://primary.example.invalid/sub"'
  echo 'vps_nodes:'
  echo '  - name: "LAX"'
  echo '    region: "US"'
  echo '    server: "198.51.100.12"'
  echo '    port: "443"'
  echo "    uuid: \"${U1}-${U2}-${U3}-${U4}-${U5}\""
  echo '    sni: "www.microsoft.com"'
  echo "    public_key: \"$(printf 'A%.0s' $(seq 1 43))\""
  echo '    short_id: "01234567"'
} > "$SFIX/oc/sec_providers/secrets.yaml"
chmod 600 "$SFIX/oc/sec_providers/secrets.yaml"
env -u MAIN_TPL -u SECRETS_TPL -u HOMENET_SENSITIVE_LIST \
  HOMENET_SHARE_DIR="$IROOT/usr/share/homenet" OPENCLASH_DIR="$SFIX/oc" BACKUP_DIR="$SFIX/backups" \
  SECRETS_FILE="$SFIX/oc/sec_providers/secrets.yaml" \
  "$IROOT/usr/bin/homenet" sync --dry-run > "$SFIX/out.txt" 2> "$SFIX/err.txt" \
  || { echo "FAIL: packaged sync --dry-run"; cat "$SFIX/out.txt" "$SFIX/err.txt"; exit 1; }
cat "$SFIX/out.txt"
# negative control: without the packaged list the same render must fail
mv "$IROOT/usr/share/homenet/openclash/domestic-sensitive-direct.list" "$SFIX/list.away"
if env -u MAIN_TPL -u SECRETS_TPL -u HOMENET_SENSITIVE_LIST \
  HOMENET_SHARE_DIR="$IROOT/usr/share/homenet" OPENCLASH_DIR="$SFIX/oc" BACKUP_DIR="$SFIX/backups" \
  SECRETS_FILE="$SFIX/oc/sec_providers/secrets.yaml" \
  "$IROOT/usr/bin/homenet" sync --dry-run > "$SFIX/out-neg.txt" 2>&1; then
  if [ -f /etc/openclash/domestic-sensitive-direct.list ]; then
    echo "note: /etc/openclash fallback list present on runner; negative control not conclusive"
  else
    echo "FAIL: sync --dry-run passed without the packaged domestic-sensitive list"; cat "$SFIX/out-neg.txt"; exit 1
  fi
else
  echo "negative control OK: render fails without the packaged list"
fi
mv "$SFIX/list.away" "$IROOT/usr/share/homenet/openclash/domestic-sensitive-direct.list"

echo "== gate 5: exec-legacy lookup paths (internal/surface) == installed locations; no secrets-engine.py"
# Go builds filepath.Join(platform.ShareDir(), rel) for every
# legacyScript("<rel>", ...) route; ShareDir() defaults to /usr/share/homenet.
grep -q 'const DefaultShareDir = "/usr/share/homenet"' internal/platform/cli_env.go \
  || { echo "FAIL: platform.DefaultShareDir is not /usr/share/homenet"; exit 1; }
grep -o 'legacyScript("[^"]*"' internal/surface/cli_main.go | sed 's/^legacyScript("//; s/"$//' | LC_ALL=C sort > "$TMP/legacy-go.txt"
awk '$2 ~ /\.sh$/ && $3 !~ /^vps\// {print $3}' "$TMP/manifest.txt" | LC_ALL=C sort > "$TMP/legacy-pkg.txt" # T-C V2-5: vps/ deploy script checked below
echo "Go exec-legacy rel paths:"; cat "$TMP/legacy-go.txt"
[ "$(wc -l < "$TMP/legacy-go.txt")" -eq 3 ] || { echo "FAIL: expected exactly 3 exec-legacy routes"; exit 1; }
diff -u "$TMP/legacy-go.txt" "$TMP/legacy-pkg.txt" || { echo "FAIL: packaged scripts differ from Go exec-legacy routes"; exit 1; }
while read -r rel; do
  [ -f "$IROOT/$SHARE_PREFIX$rel" ] || { echo "FAIL: /$SHARE_PREFIX$rel not installed"; exit 1; }
  echo "lookup <share>/$rel == installed /$SHARE_PREFIX$rel OK"
done < "$TMP/legacy-go.txt"
# T-C V2-5 / v1.3 B3c: the VPS scripts excluded above are still checked:
# exactly the two vps/ entries (deploy-node.sh, acme-renew.sh), 0755,
# sha256 == repository original, and never an exec-legacy route (they only
# travel to a VPS: fs.write for the deploy script, the operator for acme).
awk '$3 ~ /^vps\// {print $1, $2, $3}' "$TMP/manifest.txt" > "$TMP/vps-pkg.txt"
printf '%s\n' "0755 ${SHARE_PREFIX}vps/deploy-node.sh vps/deploy-node.sh" "0755 ${SHARE_PREFIX}vps/acme-renew.sh vps/acme-renew.sh" > "$TMP/vps-want.txt"
diff -u "$TMP/vps-want.txt" "$TMP/vps-pkg.txt" || { echo "FAIL: vps/ MANIFEST entries must be exactly 0755 ${SHARE_PREFIX}vps/{deploy-node.sh,acme-renew.sh}"; exit 1; }
for vs in deploy-node.sh acme-renew.sh; do
  VPS_INST="$IROOT/${SHARE_PREFIX}vps/$vs"
  [ -f "$VPS_INST" ] || { echo "FAIL: $VPS_INST not installed"; exit 1; }
  [ "$(stat -c '%a' "$VPS_INST")" = "755" ] || { echo "FAIL: $VPS_INST mode is not 0755"; exit 1; }
  a=$(sha256sum "$VPS_INST" | awk '{print $1}'); b=$(sha256sum "vps/$vs" | awk '{print $1}')
  [ "$a" = "$b" ] || { echo "FAIL: $VPS_INST sha256 differs from vps/$vs"; exit 1; }
  echo "$a  /${SHARE_PREFIX}vps/$vs  mode=755  SHA256_MATCH (VPS script, not an exec-legacy route)"
done
if grep -q 'vps/' "$TMP/legacy-go.txt"; then echo "FAIL: the VPS deploy script must not be an exec-legacy route"; exit 1; fi
if find "$TMP"/ipk-*/x/root -name 'secrets-engine.py' | grep -q .; then
  echo "FAIL: secrets-engine.py must not be packaged"; exit 1
fi
if grep -q 'python3 "\$ENGINE"' "$IROOT/usr/share/homenet/backup/backup-manager.sh"; then
  echo "FAIL: packaged backup-manager.sh still calls python3 secrets-engine.py"; exit 1
fi
grep -q '__engine safe-restore "\$BACKUP_DIR" "\$arch" / --dry-run' "$IROOT/usr/share/homenet/backup/backup-manager.sh" \
  || { echo "FAIL: packaged backup-manager.sh verify does not use Go __engine"; exit 1; }
echo "secrets-engine.py not packaged; backup-manager.sh verify uses Go __engine"

echo "== gate 6: installed homenet runs the packaged exec-legacy scripts via /bin/bash"
LFIX="$TMP/legacy"
mkdir -p "$LFIX/oc/sec_providers" "$LFIX/backups"
chmod 700 "$LFIX/oc/sec_providers"
legacy_env() {
  env -u HOMENET_GO_BIN HOMENET_SHARE_DIR="$IROOT/usr/share/homenet" \
    OPENCLASH_DIR="$LFIX/oc" SEC_DIR="$LFIX/oc/sec_providers" BACKUP_DIR="$LFIX/backups" \
    CERT_BASE_DIR="$LFIX/certs" "$@"
}
legacy_env "$IROOT/usr/bin/homenet" audit > "$LFIX/audit.txt" 2>&1 || { cat "$LFIX/audit.txt"; echo "FAIL: homenet audit"; exit 1; }
grep -q '\[sec-audit\] 审计结束' "$LFIX/audit.txt" || { cat "$LFIX/audit.txt"; echo "FAIL: audit output"; exit 1; }
legacy_env "$IROOT/usr/bin/homenet" diag --offline > "$LFIX/diag.txt" 2>&1 || { cat "$LFIX/diag.txt"; echo "FAIL: homenet diag --offline"; exit 1; }
grep -q '\[net-diag\] \[3/3\] 已启用 --offline' "$LFIX/diag.txt" || { cat "$LFIX/diag.txt"; echo "FAIL: diag output"; exit 1; }
legacy_env "$IROOT/usr/bin/homenet" backup list > "$LFIX/list.txt" 2>&1 || { cat "$LFIX/list.txt"; echo "FAIL: homenet backup list"; exit 1; }
grep -q '\[backup-mgr\]' "$LFIX/list.txt" || { cat "$LFIX/list.txt"; echo "FAIL: backup list output"; exit 1; }
echo "audit / diag --offline / backup list OK via installed exec-legacy"

echo "== gate 7: backup verify through the Go engine (installed layout)"
# Snapshot made by the Go engine itself (policy create-snapshot), so verify
# exercises a real manifest-bearing archive.
VFIX="$TMP/verify"
SR="$VFIX/src"; SOC="$SR/etc/openclash"
mkdir -p "$VFIX/backups" "$VFIX/rroot" "$SR/etc/config" "$SOC/config" "$SOC/sec_providers"
echo "config openclash 'config'" > "$SR/etc/config/openclash"
echo "mixed-port: 7890" > "$SOC/config/OpenClash-v3.1.2-Final.yaml"
echo "proxies: []" > "$SOC/sec_providers/landing_nodes.yaml"
"$IROOT/usr/bin/homenet" __engine create-snapshot "$VFIX/backups" "$SR" "$SOC" 1 \
  "$SOC/config/OpenClash-v3.1.2-Final.yaml" "$SOC/sec_providers/landing_nodes.yaml" \
  "$SOC/sec_providers/high_risk_custom.yaml" "$SOC/rule_provider/high_risk_custom.yaml" \
  "$SOC/sec_providers/secrets.yaml" "$VFIX/rroot" > "$VFIX/snap.out" 2> "$VFIX/snap.err" \
  || { cat "$VFIX/snap.err"; echo "FAIL: create-snapshot fixture"; exit 1; }
snap=$(tail -n 1 "$VFIX/snap.out")
[ -f "$snap" ] || { cat "$VFIX/snap.out" "$VFIX/snap.err"; echo "FAIL: could not create verify fixture snapshot"; exit 1; }
# a) HOMENET_GO_BIN points at the packaged binary (the runner has no
#    /usr/bin/homenet; the default path is exercised in the rootfs job);
#    PATH contains no python3, so only the Go engine can answer.
NOPY="$VFIX/nopy"; mkdir -p "$NOPY"
for t in bash env dirname basename cat tr ls; do ln -sf "$(command -v "$t")" "$NOPY/$t"; done
PATH="$NOPY" BACKUP_DIR="$VFIX/backups" HOMENET_GO_BIN="$IROOT/usr/bin/homenet" \
  "$NOPY/bash" "$IROOT/usr/share/homenet/backup/backup-manager.sh" verify "$snap" > "$VFIX/v.txt" 2>&1 \
  || { cat "$VFIX/v.txt"; echo "FAIL: backup verify via Go engine"; exit 1; }
cat "$VFIX/v.txt"
grep -q '\[dry-run\] SHA256 与安全审查通过' "$VFIX/v.txt" || { echo "FAIL: verify output"; exit 1; }
# b) tampered archive: Go engine rejects, exit != 0
cp "$snap" "$VFIX/backups/tampered.tar.gz"; cp "$snap.sha256" "$VFIX/backups/tampered.tar.gz.sha256"
printf 'x' >> "$VFIX/backups/tampered.tar.gz"
if PATH="$NOPY" BACKUP_DIR="$VFIX/backups" HOMENET_GO_BIN="$IROOT/usr/bin/homenet" \
  "$NOPY/bash" "$IROOT/usr/share/homenet/backup/backup-manager.sh" verify "$VFIX/backups/tampered.tar.gz" > "$VFIX/t.txt" 2>&1; then
  cat "$VFIX/t.txt"; echo "FAIL: tampered archive accepted"; exit 1
fi
cat "$VFIX/t.txt"
grep -q '\[safe-restore\]\[ERR\]' "$VFIX/t.txt" || { echo "FAIL: tampered archive not rejected by the Go engine"; exit 1; }
# c) no Go binary: error, exit 1, no python fallback
set +e
PATH="$NOPY" BACKUP_DIR="$VFIX/backups" HOMENET_GO_BIN="$VFIX/missing-homenet" \
  "$NOPY/bash" "$IROOT/usr/share/homenet/backup/backup-manager.sh" verify "$snap" > "$VFIX/m.txt" 2>&1
rc=$?
set -e
cat "$VFIX/m.txt"
[ "$rc" -eq 1 ] && grep -q '\[backup-mgr\]\[ERR\] verify 需要 Go 引擎' "$VFIX/m.txt" \
  || { echo "FAIL: missing Go binary must exit 1 with [backup-mgr][ERR] (rc=$rc)"; exit 1; }
echo "backup verify: Go engine pass / tamper reject / missing-binary fail-closed OK"

echo "== gate 8: native CLI sync --dry-run maxrss <= 48 MiB (blueprint §1.3)"
# PR-G4 C5: the bash homenet and its S3-1 seam are removed; only the Go
# binary is measured.
RFIX="$TMP/rss"
mkdir -p "$RFIX/oc/sec_providers" "$RFIX/oc/config" "$RFIX/backups"
cp "$SFIX/oc/sec_providers/secrets.yaml" "$RFIX/oc/sec_providers/secrets.yaml"
chmod 600 "$RFIX/oc/sec_providers/secrets.yaml"
rss_run() {
  label="$1"; shift
  env -u HOMENET_ENGINE -u HOMENET_SENSITIVE_LIST OPENCLASH_DIR="$RFIX/oc" BACKUP_DIR="$RFIX/backups" \
    MAIN_TPL="$ROOT/openclash/OpenClash-v3.1.2-Final.example.yaml" \
    SECRETS_FILE="$RFIX/oc/sec_providers/secrets.yaml" \
    /usr/bin/time -f '%M' -o "$RFIX/rss-$label.txt" "$@" sync --dry-run > "$RFIX/out-$label.txt" 2> "$RFIX/err-$label.txt" \
    || { echo "FAIL: $label sync --dry-run"; cat "$RFIX/out-$label.txt" "$RFIX/err-$label.txt"; exit 1; }
  grep -q '渲染校验通过' "$RFIX/out-$label.txt" || { echo "FAIL: $label render not reached"; cat "$RFIX/out-$label.txt"; exit 1; }
  rss=$(tail -n 1 "$RFIX/rss-$label.txt")
  echo "$label sync --dry-run maxrss = ${rss} KB ($(awk -v s="$rss" 'BEGIN{printf "%.2f", s/1024}') MiB)"
  [ "$rss" -le 49152 ] || { echo "FAIL: $label maxrss ${rss} KB > 48 MiB"; exit 1; }
}
HOMENET_GO_BIN='' rss_run native-go "$TMP/homenet-amd64"
echo "ALL G3 FINAL GATES PASSED"
