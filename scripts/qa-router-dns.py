#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only QA for the five service exits on an idle test router.

Compare a public A lookup with the traffic delta on the running core's DoH
connections. No settings are modified and no caches are flushed. A cache hit
or overlapping traffic is inconclusive. No proxy or private pool names,
addresses, response bodies or controller credentials are printed.
"""
from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import time

SPEC = importlib.util.spec_from_file_location("hot", Path(__file__).with_name("qa-router-hot-apply.py"))
hot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hot)

DOMAINS = {
    "openai": ("api.openai.com", "chatgpt.com", "openai.com"),
    "anthropic": ("api.anthropic.com", "claude.ai", "anthropic.com"),
    "youtube": ("www.youtube.com", "youtube.com", "music.youtube.com"),
    "netflix": ("www.netflix.com", "netflix.com", "help.netflix.com"),
    "telegram": ("telegram.org", "t.me", "web.telegram.org"),
}
EXIT_LABELS = {"🤖 AI专用": "AI", "💎 高质量IP专用": "HQ", "Proxies": "PROXY",
               "Netflix": "NETFLIX", "YouTube": "YOUTUBE"}
REMOTE = {"1.1.1.1", "8.8.8.8"}


def label(name):
    return "pool" if name.startswith("🛡️ 自建-") else EXIT_LABELS.get(name, "other")


def connections(get):
    result = {}
    for row in get("/connections").get("connections") or []:
        md = row["metadata"]
        if str(md.get("destinationPort")) != "443":
            continue
        if md.get("destinationIP") in REMOTE or md.get("host") in REMOTE:
            result[row["id"]] = (row["upload"], row["download"], tuple(row["chains"]))
    return result


def probe(get, domain, target):
    # Mihomo publishes connection totals periodically. Separate lookups
    # so the previous query cannot be attributed to the next service.
    time.sleep(1.2)
    before = connections(get)
    reply = get("/dns/query?name=" + domain + "&type=A")
    # Capture the first response before the core reuses the connection.
    time.sleep(0.15)
    after = connections(get)
    # Both a request and response must be observed. A late ACK on a reused
    # connection for a different group is not evidence of a query.
    paths = []
    for key, (up, down, chain) in after.items():
        old_up, old_down, _ = before.get(key, (0, 0, ()))
        if up - old_up >= 64 and down - old_down >= 64 and chain:
            paths.append(chain[-1])
    answers = len(reply.get("Answer") or [])
    if reply.get("Status") != 0 or not answers:
        result = "lookup_failed"
    elif not paths or len(set(paths)) > 1:
        result = "inconclusive"
    elif paths[0] != target:
        result = "different_exit"
    else:
        result = "verified"
    return dict(result=result, answers=answers, expected=label(target),
                observed=sorted({label(name) for name in paths}), connections=len(paths))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("services", nargs="*", default=list(DOMAINS))
    args = parser.parse_args()
    if not set(args.services).issubset(DOMAINS):
        parser.error("unsupported service")
    pid = hot.core_pid()
    port, secret, _ = hot.controller_info()

    def get(path):
        return hot.get(port, secret, path)

    rules = get("/rules")["rules"]
    ok = True
    for key in args.services:
        targets = [r["proxy"] for r in rules if r["payload"] == key + "_domain"]
        if len(targets) != 1:
            hot.event("dns", service=key, result="missing_or_covered")
            ok = False
            continue
        try:
            for host in DOMAINS[key]:
                result = probe(get, host, targets[0])
                if result["result"] != "inconclusive" or result["connections"]:
                    break
        except (OSError, KeyError, ValueError):
            result = dict(result="query_error")
        hot.event("dns", service=key, **result)
        ok &= result["result"] == "verified"
    return 0 if ok and pid == hot.core_pid() else 1


if __name__ == "__main__":
    raise SystemExit(main())
