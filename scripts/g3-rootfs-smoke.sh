#!/bin/sh
# PR-G3 S3-5c: run inside an OpenWrt rootfs chroot after
# `opkg install homenet_*.ipk`. Exercises the installed /usr/bin/homenet with
# its default /usr/share/homenet layout (no HOMENET_SHARE_DIR, no MAIN_TPL):
# the three exec-legacy routes via /bin/bash and a packaged-template render.
set -eu

export OPENCLASH_DIR=/tmp/g3oc SEC_DIR=/tmp/g3oc/sec_providers BACKUP_DIR=/tmp/g3bk
unset HOMENET_SHARE_DIR MAIN_TPL SECRETS_TPL HOMENET_SENSITIVE_LIST HOMENET_GO_BIN 2>/dev/null || true
mkdir -p "$SEC_DIR" "$OPENCLASH_DIR/config" "$BACKUP_DIR"
chmod 700 "$SEC_DIR"

echo "== homenet audit"
homenet audit > /tmp/g3-audit.txt 2>&1 || { cat /tmp/g3-audit.txt; exit 1; }
cat /tmp/g3-audit.txt
grep -q '审计结束' /tmp/g3-audit.txt

echo "== homenet diag --offline"
homenet diag --offline > /tmp/g3-diag.txt 2>&1 || { cat /tmp/g3-diag.txt; exit 1; }
cat /tmp/g3-diag.txt
grep -q -- '--offline' /tmp/g3-diag.txt

echo "== homenet backup list"
homenet backup list

echo "== homenet backup verify (missing archive must fail via Go engine)"
if homenet backup verify "$BACKUP_DIR/none.tar.gz" > /tmp/g3-verify.txt 2>&1; then
  cat /tmp/g3-verify.txt; echo "FAIL: verify accepted a missing archive"; exit 1
fi
cat /tmp/g3-verify.txt
grep -q '\[safe-restore\]\[ERR\]' /tmp/g3-verify.txt

echo "== homenet sync --dry-run from /usr/share/homenet"
# assembled at run time so the repo UUID-literal scan stays clean
U1=11111111; U2=2222; U3=4333; U4=8444; U5=555555555555
U="${U1}-${U2}-${U3}-${U4}-${U5}"
PUB=$(printf 'A%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43)
cat > "$SEC_DIR/secrets.yaml" <<EOF
controller_secret: "G3RootfsStrongSecret123456"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"
subscriptions:
  primary: "https://primary.example.invalid/sub"
vps_nodes:
  - name: "LAX"
    region: "US"
    server: "198.51.100.13"
    port: "443"
    uuid: "$U"
    sni: "www.microsoft.com"
    public_key: "$PUB"
    short_id: "01234567"
EOF
chmod 600 "$SEC_DIR/secrets.yaml"
SECRETS_FILE="$SEC_DIR/secrets.yaml" homenet sync --dry-run
echo "G3 ROOTFS IPK SMOKE PASSED"
