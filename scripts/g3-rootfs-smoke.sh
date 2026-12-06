#!/bin/sh
# PR-G3 S3-5c: run inside an OpenWrt rootfs chroot after
# `opkg install homenet_*.ipk`. Exercises the installed /usr/bin/homenet with
# its default /usr/share/homenet layout (no HOMENET_SHARE_DIR, no MAIN_TPL):
# the three exec-legacy routes via /bin/bash and a packaged v4 compile.
set -eu

export OPENCLASH_DIR=/tmp/g3oc SEC_DIR=/tmp/g3oc/sec_providers BACKUP_DIR=/tmp/g3bk
unset HOMENET_SHARE_DIR HOMENET_GO_BIN 2>/dev/null || true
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

echo "== homenet sync --dry-run from /usr/share/homenet (v4 intent through rpcd)"
export HOMENET_ETC=/tmp/g3etc CORE_BIN=/tmp/g3oc/no-core
printf '%s' '{"ref":"sub_a","type":"url","value":"https://sub.example.invalid/x"}' | homenet __rpcd call secret_set | grep -q '"ok":true'
printf '%s' '{"ref":"node_a","type":"node","fields":{"protocol":"anytls","server":"203.0.113.9","port":"443","password":"G3RootfsPw"}}' | homenet __rpcd call secret_set | grep -q '"ok":true'
printf '%s' '{"base_revision":0,"intent":{"schema_version":1,"airports":[{"id":"s1","role":"standard","priority":1,"subscription_ref":"sub_a"}],"self_nodes":[{"id":"n1","region":"HK","node_ref":"node_a","mode":"direct","via":null}]}}' | homenet __rpcd call intent_set | grep -q '"ok":true'
homenet sync --dry-run > /tmp/g3-sync.txt 2>&1 || { cat /tmp/g3-sync.txt; exit 1; }
cat /tmp/g3-sync.txt
grep -q 'I-5 复验通过' /tmp/g3-sync.txt
echo "G3 ROOTFS IPK SMOKE PASSED"
