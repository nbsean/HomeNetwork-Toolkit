#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Test-router harness. Apply one staged generation only via HomeNet's hot path.

Run on the test router with Python 3, Ruby/YAML and OpenClash. After an
explicit start pass --started-after with the epoch taken before starting it.
Stdout is a sanitized JSONL event stream. No controller headers, response
bodies, configuration values or node names are included.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

RUNNING = "/etc/openclash/HomeNet-v4.yaml"
START_LOG = Path("/tmp/openclash_start.log")
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
CONFIG_INFO = """
y=YAML.load_file(ARGV.fetch(0))
puts y.fetch('external-controller').split(':').last
puts y.fetch('secret','')
puts y.fetch('rule-providers').keys
"""

# Only inspect the status already requested by HomeNet's curl invocation.
# All other calls run directly. Keep the real response and exit code intact.
CURL_SHIM = r"""#!/bin/sh
put=0; reload=0; phase=restore
for arg do
    case "$arg" in
        PUT) put=1 ;;
        */configs\?force=true) reload=1 ;;
    esac
done
if [ "$put$reload" != 11 ]; then exec "$QA_REAL_CURL" "$@"; fi
# The first PUT can reuse the running path for an identical config.
[ -s "$QA_RECEIPTS" ] || phase=apply
out=$("$QA_REAL_CURL" "$@"); rc=$?
status=$(printf '%s' "$out" | tail -n 1)
case "$status" in [0-9][0-9][0-9]) ;; *) status=000 ;; esac
printf '%s %s %s\n' "$phase" "$status" "$rc" >>"$QA_RECEIPTS"
printf '%s' "$out"
exit "$rc"
"""


def event(stage, **fields):
    print(json.dumps(dict(stage=stage, **fields)), flush=True)


def controller_info():
    data = subprocess.check_output(["ruby", "-ryaml", "-e", CONFIG_INFO, RUNNING],
                                   stderr=subprocess.DEVNULL, timeout=8)
    port, secret, *providers = data.decode().splitlines()
    if not providers:
        raise ValueError("empty provider catalog")
    return int(port), secret, set(providers)


def core_pid():
    pids = subprocess.check_output(["pidof", "clash"], timeout=3).split()
    for value in pids:
        pid = int(value)
        args = Path("/proc", str(pid), "cmdline").read_bytes().split(b"\0")
        if any(a == b"-f" and b == os.fsencode(RUNNING) for a, b in zip(args, args[1:])):
            return pid
    raise ValueError("no matching core")


def started(pid, since):
    # Field 22 is the process start time in ticks since boot.
    stat = Path("/proc", str(pid), "stat").read_text().rsplit(")", 1)[1].split()
    boot = int(re.search(r"(?m)^btime (\d+)$", Path("/proc/stat").read_text())[1])
    cutoff = max(since, boot + int(stat[19]) // os.sysconf("SC_CLK_TCK"))
    for line in reversed(START_LOG.read_text(errors="replace").splitlines()):
        if "OpenClash Start Successful" in line:
            return datetime.datetime.fromisoformat(line[:19]).timestamp() >= cutoff
        if "OpenClash Start Running" in line or "OpenClash Stop Running" in line:
            return False
    return False


def get(port, secret, endpoint):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, endpoint))
    if secret:
        req.add_header("Authorization", "Bearer " + secret)
    with OPENER.open(req, timeout=3) as reply:
        return json.load(reply)


def wait_ready(since, timeout):
    begin = time.monotonic()
    last_pid = None
    samples = 0
    info = None
    previous = None
    while time.monotonic() - begin < timeout:
        stage = "startup"
        try:
            pid = core_pid()
            if not started(pid, since):
                raise ValueError("startup incomplete")
            if pid != last_pid or info is None:
                samples = 0
                info = controller_info()
            last_pid = pid
            port, secret, expected = info
            stage = "controller"
            if not get(port, secret, "/version").get("version"):
                raise ValueError("missing version")
            stage = "providers"
            live = get(port, secret, "/providers/rules")["providers"]
            if not all(live.get(k, {}).get("ruleCount", 0) > 0 for k in expected):
                raise ValueError("incomplete providers")
            if core_pid() != pid:
                raise ValueError("core changed")
            stage = "stable"
            samples += 1
            if samples >= 3:
                event("ready", seconds=round(time.monotonic()-begin, 1), providers=len(expected),
                      samples=samples, pid=pid)
                return pid
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            samples = 0
            info = None
        if stage != previous:
            event("waiting", condition=stage)
            previous = stage
        time.sleep(2)
    event("readiness_timeout", condition=previous)
    return None


def classify(receipt, verified):
    if not receipt or receipt[1] != "0" or receipt[0] not in ("200", "204"):
        return "request_failed"
    return "verified" if verified else "postcheck_failed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("generation")
    parser.add_argument("--started-after", type=int, default=0)
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()
    if not re.fullmatch(r"g4-\d{8}T\d{6}Z-[0-9a-f]{8}", args.generation):
        parser.error("invalid generation id")
    pid = wait_ready(args.started_after, args.timeout)
    if not pid:
        return 1
    with tempfile.TemporaryDirectory(prefix="hnt-hot-qa.") as tmp:
        shim = Path(tmp, "curl")
        shim.write_text(CURL_SHIM)
        shim.chmod(0o700)
        trace = Path(tmp, "receipts")
        trace.touch(mode=0o600)
        env = dict(os.environ, QA_REAL_CURL=shutil.which("curl"), QA_RECEIPTS=str(trace),
                   PATH=tmp+":"+os.environ["PATH"], HOMENET_REQUIRE_WINDOW="1")
        begin = time.monotonic()
        app = subprocess.run(["homenet", "apply", "--generation", args.generation],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        log = app.stdout.decode(errors="replace")
        receipts = {}
        for line in trace.read_text().splitlines():
            phase, status, rc = line.split()
            receipts[phase] = (status, rc)
        if "[apply] 热重载" not in log:
            event("not_hot_applied", exit_code=app.returncode)
            return 1
        ok = "热重载完成" in log and not app.returncode
        try:
            same_pid = core_pid() == pid
        except (OSError, ValueError, subprocess.SubprocessError):
            same_pid = False
        for phase in ("apply", "restore"):
            if phase == "restore" and "正在经控制器恢复" not in log:
                continue
            receipt = receipts.get(phase)
            checked = (ok and same_pid) if phase == "apply" else app.returncode == 2
            event(phase, result=classify(receipt, checked),
                  http=receipt[0] if receipt else None, curl_exit=int(receipt[1]) if receipt else None)
        event("finished", same_pid=same_pid, exit_code=app.returncode,
              seconds=round(time.monotonic()-begin, 1))
        return 0 if same_pid and classify(receipts.get("apply"), ok) == "verified" else 1


if __name__ == "__main__":
    sys.exit(main())
