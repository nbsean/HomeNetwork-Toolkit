#!/usr/bin/env bash
# PR-G3 S3-5 final gates (blueprint §1.3, rulings C2.4 / C2.9). Every gate
# fails hard; nothing is skipped or relaxed. Run on an Ubuntu runner with
# Go 1.24. The G2 gates (scripts/g2-final-gates.sh) stay unchanged.
set -euo pipefail

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
# shellcheck source=scripts/size-limits.conf
. "$ROOT/scripts/size-limits.conf"
TMP="${RUNNER_TEMP:-$(mktemp -d)}/g3-final"
rm -rf "$TMP"
mkdir -p "$TMP"
PKG="$ROOT/packaging/homenet"
SHARE_PREFIX="usr/share/homenet/"
DOC_PREFIX="usr/share/doc/homenet/"

VERSION="$(git describe --always --dirty 2>/dev/null || echo unknown)"
# gate 1: scripts/size-gate.sh (limits in scripts/size-limits.conf; shared with G2)  # T-C V2-3, v1.3 B1, v1.4 S1
bash "$ROOT/scripts/size-gate.sh" "$TMP" "$VERSION"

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
  # V2-1: the sysupgrade keep list has a fixed destination.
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
  if [ "$dst" = "etc/init.d/homenet-media" ]; then
    [ "$src" = "packaging/homenet/media.init" ] || { echo "FAIL: unexpected media hook source"; exit 1; }
    continue
  fi
  if [ "$dst" = "etc/init.d/homenet-recover" ]; then
    [ "$src" = "packaging/homenet/recover.init" ] || { echo "FAIL: unexpected recovery hook source"; exit 1; }
    continue
  fi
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
  ipk="$out/homenet_4.11.0-1_${pkgarch}.ipk"
  sz=$(stat -c%s "$ipk")
  echo "homenet_4.11.0-1_${pkgarch}.ipk size: $sz bytes ($(awk -v s="$sz" 'BEGIN{printf "%.2f", s/1048576}') MiB)"
  [ "$sz" -le "$HOMENET_IPK_MAX" ] || { echo "FAIL: $pkgarch IPK exceeds $HOMENET_IPK_MAX B"; exit 1; }
  x="$out/x"; mkdir -p "$x/outer" "$x/root" "$x/ctrl"
  tar -xzf "$ipk" -C "$x/outer"
  tar -xzf "$x/outer/control.tar.gz" -C "$x/ctrl"
  tar -xzf "$x/outer/data.tar.gz" -C "$x/root"
  # Keep the SDK and the standalone package lifecycle identical, including
  # Make's doubled dollars in the upgrade argument and the cron marker.
  for hook in postinst prerm; do
    sh -n "$x/ctrl/$hook"
    awk -v hook="$hook" '$0=="define Package/homenet/" hook {found=1; next}
      found && $0=="endef" {exit}
      found {gsub(/\$\$/, "$"); print}' "$PKG/Makefile" > "$x/$hook.expected"
    diff -u "$x/$hook.expected" "$x/ctrl/$hook"
  done
  cat "$x/ctrl/control"
  grep -qx "Architecture: $pkgarch" "$x/ctrl/control" || { echo "FAIL: $pkgarch control Architecture"; exit 1; }
  if [ -n "$sh_dep" ]; then
    grep -qx "Depends: $sh_dep" "$x/ctrl/control" || { echo "FAIL: $pkgarch control Depends"; exit 1; }
  else
    ! grep -q '^Depends:' "$x/ctrl/control" || { echo "FAIL: $pkgarch control must not declare Depends"; exit 1; }
  fi
  ! grep -qi 'bash' "$x/ctrl/control" || { echo "FAIL: $pkgarch depends on bash"; exit 1; }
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

echo "== gate 4: installed x86_64 payload compiles a v4 intent from the /usr/share/homenet layout (sync --dry-run)"
IROOT="$TMP/ipk-x86_64/x/root"
SFIX="$TMP/sync-share"
mkdir -p "$SFIX/oc/config" "$SFIX/backups" "$SFIX/etc"
fixture_env() {
  env HOMENET_SHARE_DIR="$IROOT/usr/share/homenet" OPENCLASH_DIR="$SFIX/oc" BACKUP_DIR="$SFIX/backups" \
    HOMENET_ETC="$SFIX/etc" CORE_BIN="$SFIX/no-core" "$@"
}
printf '%s' '{"ref":"sub_a","type":"url","value":"https://sub.example.invalid/x"}' | fixture_env "$IROOT/usr/bin/homenet" __rpcd call secret_set | grep -q '"ok":true' || { echo "FAIL: fixture secret"; exit 1; }
printf '%s' '{"ref":"node_a","type":"node","fields":{"protocol":"anytls","server":"203.0.213.9","port":"443","password":"G3SynthPw"}}' | fixture_env "$IROOT/usr/bin/homenet" __rpcd call secret_set | grep -q '"ok":true' || { echo "FAIL: fixture node"; exit 1; }
printf '%s' '{"base_revision":0,"intent":{"schema_version":1,"airports":[{"id":"s1","role":"standard","priority":1,"subscription_ref":"sub_a"}],"self_nodes":[{"id":"n1","region":"HK","node_ref":"node_a","mode":"direct","via":null}]}}' | fixture_env "$IROOT/usr/bin/homenet" __rpcd call intent_set | grep -q '"ok":true' || { echo "FAIL: fixture intent"; exit 1; }
fixture_env "$IROOT/usr/bin/homenet" sync --dry-run > "$SFIX/out.txt" 2> "$SFIX/err.txt" \
  || { echo "FAIL: packaged sync --dry-run"; cat "$SFIX/out.txt" "$SFIX/err.txt"; exit 1; }
cat "$SFIX/out.txt"
# negative control: without the packaged skeleton the compile must fail
mv "$IROOT/usr/share/homenet/openclash/HomeNet-v4.skeleton.yaml" "$SFIX/skel.away"
if fixture_env "$IROOT/usr/bin/homenet" sync --dry-run > "$SFIX/out-neg.txt" 2>&1; then
  echo "FAIL: sync --dry-run passed without the packaged skeleton"; cat "$SFIX/out-neg.txt"; exit 1
fi
echo "negative control OK: compile fails without the packaged skeleton"
mv "$SFIX/skel.away" "$IROOT/usr/share/homenet/openclash/HomeNet-v4.skeleton.yaml"
# an unmanaged router (no intent) is refused, never a fallback
mkdir -p "$SFIX/etc-empty"
if env HOMENET_SHARE_DIR="$IROOT/usr/share/homenet" OPENCLASH_DIR="$SFIX/oc" BACKUP_DIR="$SFIX/backups" HOMENET_ETC="$SFIX/etc-empty" \
  "$IROOT/usr/bin/homenet" sync --dry-run > "$SFIX/out-un.txt" 2>&1; then
  echo "FAIL: sync passed on an unmanaged router"; cat "$SFIX/out-un.txt"; exit 1
fi
grep -q '尚未由 HomeNet 管理' "$SFIX/out-un.txt" || { echo "FAIL: unmanaged refusal text"; cat "$SFIX/out-un.txt"; exit 1; }
echo "== gate 5: only the recovery init hook and the three VPS scripts; no /bin/bash reference in the binary"
awk '$2 ~ /\.sh$/ {print $1, $2, $3}' "$TMP/manifest.txt" > "$TMP/sh-pkg.txt"
printf '%s\n' "0755 ${SHARE_PREFIX}vps/acme-renew.sh vps/acme-renew.sh" "0755 ${SHARE_PREFIX}vps/discover-nodes.sh vps/discover-nodes.sh" "0755 ${SHARE_PREFIX}vps/node-manager.sh vps/node-manager.sh" > "$TMP/sh-want.txt"
diff -u "$TMP/sh-want.txt" "$TMP/sh-pkg.txt" || { echo "FAIL: unexpected packaged .sh scripts"; exit 1; }
for vs in acme-renew.sh discover-nodes.sh node-manager.sh; do
  VPS_INST="$IROOT/${SHARE_PREFIX}vps/$vs"
  [ -f "$VPS_INST" ] || { echo "FAIL: $VPS_INST not installed"; exit 1; }
  [ "$(stat -c '%a' "$VPS_INST")" = "755" ] || { echo "FAIL: $VPS_INST mode is not 0755"; exit 1; }
  a=$(sha256sum "$VPS_INST" | awk '{print $1}'); b=$(sha256sum "vps/$vs" | awk '{print $1}')
  [ "$a" = "$b" ] || { echo "FAIL: $VPS_INST sha256 differs from vps/$vs"; exit 1; }
  echo "$a  /${SHARE_PREFIX}vps/$vs  mode=755  SHA256_MATCH (VPS script, never run on the router)"
done
if grep -q '/bin/bash' "$TMP/homenet-amd64"; then echo "FAIL: the binary references /bin/bash"; exit 1; fi
test -x "$IROOT/etc/init.d/homenet-media"
sh -n "$IROOT/etc/init.d/homenet-media"
test -x "$IROOT/etc/init.d/homenet-recover"
sh -n "$IROOT/etc/init.d/homenet-recover"
echo "OpenWrt recovery hook present; binary has no /bin/bash reference"

echo "== gate 6: installed homenet runs backup / doctor natively (no bash on PATH)"
LFIX="$TMP/native"
mkdir -p "$LFIX/oc" "$LFIX/backups" "$LFIX/nobash"
for t in env cat ls; do ln -sf "$(command -v "$t")" "$LFIX/nobash/$t"; done
PATH="$LFIX/nobash" OPENCLASH_DIR="$LFIX/oc" BACKUP_DIR="$LFIX/backups" HOMENET_ETC="$LFIX/etc" \
  "$IROOT/usr/bin/homenet" backup list > "$LFIX/list.txt" 2>&1 || { cat "$LFIX/list.txt"; echo "FAIL: homenet backup list"; exit 1; }
grep -q '\[backup-mgr\]' "$LFIX/list.txt" || { cat "$LFIX/list.txt"; echo "FAIL: backup list output"; exit 1; }
PATH="$LFIX/nobash" OPENCLASH_DIR="$LFIX/oc" BACKUP_DIR="$LFIX/backups" HOMENET_ETC="$LFIX/etc" \
  "$IROOT/usr/bin/homenet" doctor --offline > "$LFIX/doctor.txt" 2>&1 || { cat "$LFIX/doctor.txt"; echo "FAIL: homenet doctor --offline"; exit 1; }
grep -q '\[安全\]' "$LFIX/doctor.txt" && grep -q -- '--offline' "$LFIX/doctor.txt" || { cat "$LFIX/doctor.txt"; echo "FAIL: doctor sections"; exit 1; }
for gone in diag audit; do
  if "$IROOT/usr/bin/homenet" "$gone" > /dev/null 2>&1; then echo "FAIL: homenet $gone must be gone"; exit 1; fi
done
echo "backup list / doctor --offline OK natively; diag / audit removed"
echo "== gate 8: native CLI sync --dry-run maxrss <= 48 MiB (blueprint §1.3)"
/usr/bin/time -f '%M' -o "$SFIX/rss.txt" env HOMENET_SHARE_DIR="$ROOT" OPENCLASH_DIR="$SFIX/oc" BACKUP_DIR="$SFIX/backups" \
  HOMENET_ETC="$SFIX/etc" CORE_BIN="$SFIX/no-core" "$TMP/homenet-amd64" sync --dry-run > "$SFIX/out-rss.txt" 2>&1 \
  || { echo "FAIL: sync --dry-run"; cat "$SFIX/out-rss.txt"; exit 1; }
grep -q 'I-5 复验通过' "$SFIX/out-rss.txt" || { echo "FAIL: v4 compile not reached"; cat "$SFIX/out-rss.txt"; exit 1; }
rss=$(tail -n 1 "$SFIX/rss.txt")
echo "native-go sync --dry-run maxrss = ${rss} KB ($(awk -v s="$rss" 'BEGIN{printf "%.2f", s/1024}') MiB)"
[ "$rss" -le 49152 ] || { echo "FAIL: maxrss ${rss} KB > 48 MiB"; exit 1; }
echo "ALL G3 FINAL GATES PASSED"
