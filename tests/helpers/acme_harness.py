#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Minimal harness for tests/test_vps_acme_renew.py.

A throwaway root, a fake acme.sh / lego client, a fake systemctl and real
openssl-made certificate pairs. Nothing here depends on deploy-node.sh or on
the retired one-click cleanup chain.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile

WSTLS_HOST = "edge.example.net"
STATE_REL = "etc/homenet-xray/acme-state.json"
CRT_REL = "etc/homenet-xray/tls/%s.crt" % WSTLS_HOST
KEY_REL = "etc/homenet-xray/tls/%s.key" % WSTLS_HOST
SVC_REL = "etc/systemd/system/homenet-acme-renew.service"
TMR_REL = "etc/systemd/system/homenet-acme-renew.timer"
VSVC_REL = "etc/systemd/system/homenet-acme-verify.service"
VTMR_REL = "etc/systemd/system/homenet-acme-verify.timer"

# systemctl: records every call; restart/start are recorded separately so a
# test can assert that a renewal never touches a service.
SYSTEMCTL = """#!/bin/sh
echo "$*" >> "$FAKE_LOG/systemctl"
last=""
for a in "$@"; do case "$a" in --*) ;; *) last=$a ;; esac; done
case "$1" in
  is-active) [ -f "$FAKE_LOG/active" ] ;;
  is-enabled) [ -f "$FAKE_LOG/enabled/$last" ] ;;
  enable) mkdir -p "$FAKE_LOG/enabled"; touch "$FAKE_LOG/enabled/$last" ;;
  restart|start) touch "$FAKE_LOG/active"; printf '%s\\n' "$2" >> "$FAKE_LOG/started" ;;
  show) [ "$2 $3" = "-p MainPID" ] && printf 'MainPID=%s\\n' "$(printf '%s' "$4" | cksum | awk '{print $1}')" ;;
  stop|disable|daemon-reload) [ -f "$FAKE_LOG/fail-$1" ] && exit 1; exit 0 ;;
  *) exit 0 ;;
esac
"""

# acme.sh stub: logs the arguments; on --issue/--renew copies the next pair
# into the client's own ECC directory. FAKE_LOG/acme-fail makes it fail.
FAKE_CLIENT = """#!/bin/sh
echo "$*" >> "$FAKE_LOG/acme"
[ -f "$FAKE_LOG/acme-fail" ] && exit 1
dom=""
prev=""
for a in "$@"; do [ "$prev" = -d ] && dom=$a; prev=$a; done
[ -n "$dom" ] || exit 1
d="$HOME/.acme.sh/${dom}_ecc"
mkdir -p "$d"
cp "$FAKE_LOG/next/crt" "$d/fullchain.cer"
cp "$FAKE_LOG/next/key" "$d/$dom.key"
"""

FAKE_LEGO = """#!/bin/sh
echo "$*" >> "$FAKE_LOG/lego"
[ -f "$FAKE_LOG/acme-fail" ] && exit 1
dom="" dir="" prev=""
for a in "$@"; do [ "$prev" = --domains ] && dom=$a; [ "$prev" = --path ] && dir=$a; prev=$a; done
[ -n "$dom" ] && [ -n "$dir" ] || exit 1
mkdir -p "$dir/certificates"
cp "$FAKE_LOG/next/crt" "$dir/certificates/$dom.crt"
cp "$FAKE_LOG/next/key" "$dir/certificates/$dom.key"
"""


class AcmeHarness:
    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = self.tmp.name
        self.root = os.path.join(base, "root")
        self.bin = os.path.join(base, "bin")
        self.logdir = os.path.join(base, "log")
        self.home = os.path.join(base, "home")
        self.pairs = os.path.join(base, "pairs")
        for d in (self.root, self.bin, self.logdir, self.home, self.pairs):
            os.makedirs(d)
        self.exe(os.path.join(self.bin, "systemctl"), SYSTEMCTL)

    def close(self) -> None:
        self.tmp.cleanup()

    # ---- environment ----
    def exe(self, path: str, body: str) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)
        os.chmod(path, 0o755)

    def env(self, extra: dict | None = None) -> dict:
        env = {"PATH": self.bin + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
               "HOMENET_DEPLOY_ROOT": self.root, "FAKE_LOG": self.logdir, "HOME": self.home, "LC_ALL": "C"}
        if extra:
            env.update(extra)
        return env

    def acme(self, *args: str, stdin: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
        return subprocess.run(["sh", self.acme_path(), *args], env=self.env(), input=stdin,
                              capture_output=True, text=True, timeout=timeout)

    @staticmethod
    def acme_path() -> str:
        return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "vps", "acme-renew.sh")

    def client(self) -> None:
        self.exe(os.path.join(self.home, ".acme.sh", "acme.sh"), FAKE_CLIENT)

    def lego(self) -> None:
        self.exe(os.path.join(self.bin, "lego"), FAKE_LEGO)

    # ---- certificate helpers ----
    def pair(self, tag: str, days: int) -> tuple[bytes, bytes]:
        d = os.path.join(self.pairs, tag)
        os.makedirs(d, exist_ok=True)
        crt, key = os.path.join(d, "crt"), os.path.join(d, "key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", str(days), "-subj", "/CN=" + WSTLS_HOST, "-keyout", key, "-out", crt],
                       check=True, capture_output=True, timeout=60)
        return open(crt, "rb").read(), open(key, "rb").read()

    def next_pair(self, tag: str) -> None:
        nd = os.path.join(self.logdir, "next")
        os.makedirs(nd, exist_ok=True)
        for f in ("crt", "key"):
            shutil.copy(os.path.join(self.pairs, tag, f), os.path.join(nd, f))

    def install_pair(self, tag: str) -> None:
        crt, key = self.pair(tag, 80) if not os.path.exists(os.path.join(self.pairs, tag, "crt")) else (
            open(os.path.join(self.pairs, tag, "crt"), "rb").read(), open(os.path.join(self.pairs, tag, "key"), "rb").read())
        tls = os.path.join(self.root, "etc/homenet-xray/tls")
        os.makedirs(tls, exist_ok=True)
        open(os.path.join(tls, WSTLS_HOST + ".crt"), "wb").write(crt)
        open(os.path.join(tls, WSTLS_HOST + ".key"), "wb").write(key)

    def write_state(self, host: str = WSTLS_HOST, method: str = "dns", dns_provider: str = "dns_example",
                    client: str = "acme.sh", not_after: str = "2026-03-01T00:00:00Z") -> None:
        d = os.path.join(self.root, os.path.dirname(STATE_REL))
        os.makedirs(d, exist_ok=True)
        doc = {"host": host, "method": method, "dns_provider": dns_provider, "client": client,
               "not_after": not_after, "last_renew": "2026-01-01T00:00:00Z", "last_result": "issued"}
        with open(os.path.join(self.root, STATE_REL), "w", encoding="utf-8") as fh:
            json.dump(doc, fh, separators=(",", ":"))
        os.chmod(os.path.join(self.root, STATE_REL), 0o600)

    # ---- observations ----
    def log(self, name: str) -> str:
        p = os.path.join(self.logdir, name)
        return open(p, encoding="utf-8").read() if os.path.exists(p) else ""

    def clear(self, name: str) -> None:
        p = os.path.join(self.logdir, name)
        if os.path.exists(p):
            os.truncate(p, 0)

    def read(self, rel: str) -> bytes:
        return open(os.path.join(self.root, rel), "rb").read()

    def exists(self, rel: str) -> bool:
        return os.path.exists(os.path.join(self.root, rel))

    def mode(self, rel: str) -> int:
        return stat.S_IMODE(os.stat(os.path.join(self.root, rel)).st_mode)

    def snapshot(self) -> dict:
        out = {}
        for d, _, files in os.walk(self.root):
            for f in files:
                p = os.path.join(d, f)
                st = os.stat(p)
                out[os.path.relpath(p, self.root)] = (open(p, "rb").read(), stat.S_IMODE(st.st_mode))
        return out

    def state(self) -> dict:
        return json.loads(self.read(STATE_REL))

    def tls_files(self) -> list[str]:
        d = os.path.join(self.root, os.path.dirname(CRT_REL))
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def make_verify_units(self) -> None:
        d = os.path.join(self.root, os.path.dirname(VTMR_REL))
        os.makedirs(d, exist_ok=True)
        for rel in (VSVC_REL, VTMR_REL):
            with open(os.path.join(self.root, rel), "w", encoding="utf-8") as fh:
                fh.write("[Unit]\nDescription=legacy verify\n")
