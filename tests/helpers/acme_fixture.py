# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic services for the certificate renewal tests."""
from __future__ import annotations

import os
import shutil

PRIV = "P" * 42 + "q"
PUB = "Q" * 42 + "r"
UUID = "-".join(("1" * 8, "2" * 4, "4" + "3" * 3, "8" + "4" * 3, "5" * 12))

FAKES = {
    "systemctl": """#!/bin/sh
echo "$*" >> "$FAKE_LOG/systemctl"
case "$1" in
  is-active) [ -f "$FAKE_LOG/active" ] ;;
  restart|start)
    touch "$FAKE_LOG/active"; [ -f "$FAKE_LOG/fail-restart" ] && exit 1
    grep -qx "$2" "$FAKE_LOG/started" 2>/dev/null || printf '%s\\n' "$2" >> "$FAKE_LOG/started" ;;
  show) [ "$2 $3" = "-p MainPID" ] && printf 'MainPID=%s\\n' "$(printf '%s' "$4" | cksum | awk '{print $1}')" ;;
  *) exit 0 ;;
esac
""",
    # v1.3 B2: with a "p" flag each listener names its owner: one line per
    # started unit with its MainPID (the systemctl fake derives it from the
    # unit name), or only FAKE_LOG/holder (another process) when it exists.
    "ss": """#!/bin/sh
echo "$*" >> "$FAKE_LOG/ss"
[ -f "$FAKE_LOG/active" ] || exit 0
case "$1" in
  *p*)
    if [ -f "$FAKE_LOG/holder" ]; then pids=$(cat "$FAKE_LOG/holder")
    else pids=$(while IFS= read -r u; do printf '%s' "$u" | cksum | awk '{print $1}'; done < "$FAKE_LOG/started"); fi
    for pid in $pids; do echo "LISTEN 0 4096 0.0.0.0:$FAKE_PORT 0.0.0.0:* users:((\\"xray\\",pid=$pid,fd=3))"; done ;;
  *) echo "LISTEN 0 4096 0.0.0.0:$FAKE_PORT 0.0.0.0:*" ;;
esac
exit 0
""",
    "ip": """#!/bin/sh
echo "192.0.2.1 via 198.51.100.1 dev eth0 src 198.51.100.20 uid 0"
""",
    "uname": """#!/bin/sh
echo x86_64
""",
    "curl": """#!/bin/sh
echo "curl $*" >> "$FAKE_LOG/curl"
while [ $# -gt 0 ]; do [ "$1" = -o ] && { printf 'not the real release' > "$2"; }; shift; done
exit 0
""",
    "unzip": """#!/bin/sh
echo unzip >> "$FAKE_LOG/unzip"
exit 1
""",
}

FAKE_XRAY = """#!/bin/sh
case "$1" in
  x25519)
    if [ "$2" = -i ]; then [ "$3" = "%(priv)s" ] || exit 1; echo "PrivateKey: $3"; echo "Password: %(pub)s"; echo "Hash32: x"
    else echo "PrivateKey: %(priv)s"; echo "Password: %(pub)s"; fi ;;
  uuid) echo "%(uuid)s" ;;
  tls)
    echo "$*" >> "$FAKE_LOG/xray-tls"
    if [ "$2" = cert ]; then
      dom="" file=""
      for a in "$@"; do case "$a" in --domain=*) dom=${a#--domain=} ;; --file=*) file=${a#--file=} ;; esac; done
      [ -n "$dom" ] && [ -n "$file" ] || exit 1
      printf -- '-----BEGIN CERTIFICATE-----\\nU1lOVEhDRVJU%%s\\n-----END CERTIFICATE-----\\n' "$dom" > "$file.crt"
      printf -- '-----BEGIN PRIVATE'' KEY-----\\nU1lOVEhLRVk%%s\\n-----END PRIVATE'' KEY-----\\n' "$dom" > "$file.key"
    elif [ "$2" = hash ]; then
      crt=${3#--cert=}
      printf 'Leaf SHA256:  %%s\\n' "$(sha256sum "$crt" | cut -d' ' -f1)"
    else exit 2; fi ;;
  *) exit 2 ;;
esac
""" % {"priv": PRIV, "pub": PUB, "uuid": UUID}

# v1.3 A3h: openssl on PATH. Every subcommand but s_client runs the real
# openssl (pair check, DER hashes); s_client models the vless-ws-tls unit:
# with the unit active it serves the installed pair for -servername (and
# fails like xray when that pair does not match). FAKE_LOG/tls-mode
# overrides it: fail (handshake error), other (serves FAKE_LOG/other.crt),
# hang (never answers; the script's timeout must end it); a "-once" suffix
# applies the mode to one handshake only.
FAKE_OPENSSL = """#!/bin/sh
REAL='%s'
[ "$1" = s_client ] || exec "$REAL" "$@"
echo "$*" >> "$FAKE_LOG/s_client"
sn="" prev=""
for a in "$@"; do [ "$prev" = -servername ] && sn=$a; prev=$a; done
mode=$(cat "$FAKE_LOG/tls-mode" 2>/dev/null) || mode=serve
case "$mode" in *-once) rm -f "$FAKE_LOG/tls-mode"; mode=${mode%%-once} ;; esac
case "$mode" in
  hang) exec sleep 60 ;;
  fail) echo "handshake failure" >&2; exit 1 ;;
  other) echo "CONNECTED(00000003)"; "$REAL" x509 -in "$FAKE_LOG/other.crt"; exit 0 ;;
esac
[ -f "$FAKE_LOG/active" ] || exit 1
d="$HOMENET_DEPLOY_ROOT/etc/homenet-xray/tls"
crt="$d/$sn.crt" key="$d/$sn.key"
# v2.3.2: FAKE_LOG/served/ holds the pair the unit loaded at its last restart
# (written by the fake systemctl when FAKE_LOG/sticky exists): the unit keeps
# serving it until the next restart, like xray between its hourly re-reads
if [ -f "$FAKE_LOG/sticky" ] && [ -f "$FAKE_LOG/served/$sn.crt" ]; then
  crt="$FAKE_LOG/served/$sn.crt" key="$FAKE_LOG/served/$sn.key"
fi
a=$("$REAL" x509 -noout -pubkey -in "$crt" 2>/dev/null) || exit 1
b=$("$REAL" pkey -pubout -in "$key" 2>/dev/null) || exit 1
[ -n "$a" ] && [ "$a" = "$b" ] || exit 1
echo "CONNECTED(00000003)"
"$REAL" x509 -in "$crt"
"""


def install_fake_openssl(bin_dir: str) -> None:
    """Put FAKE_OPENSSL on bin_dir when a real openssl exists."""
    real = shutil.which("openssl")
    if not real:
        return
    path = os.path.join(bin_dir, "openssl")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(FAKE_OPENSSL % os.path.realpath(real))
    os.chmod(path, 0o755)

WSTLS_HOST = "edge.example.net"
FIXTURE_SCRIPT = os.path.join(os.path.dirname(__file__), "..", "fixtures", "deploy-node-2.4.5.sh")
