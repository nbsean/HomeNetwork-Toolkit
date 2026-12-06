"""Minimal managed (v4) router state for the Python suites.

The vault and intent are written through the binary's own rpcd methods
(secret_set, intent_set) under HOMENET_ETC, so the suites never duplicate
the on-disk formats. Synthetic values only (.invalid hosts, TEST-NET).
"""

from __future__ import annotations

import json
import subprocess


def _call(binary: str, env: dict, method: str, params: dict) -> dict:
    p = subprocess.run([binary, "__rpcd", "call", method], input=json.dumps(params), capture_output=True,
                       text=True, timeout=30, env=env)
    out = json.loads(p.stdout)
    if not out.get("ok"):
        raise AssertionError(f"{method}: {out}")
    return out


def write_minimal_intent(binary: str, env: dict, sub_url: str = "https://sub.example.invalid/x") -> None:
    """One subscription and one direct self node (anytls), revision 1."""
    _call(binary, env, "secret_set", {"ref": "sub_a", "type": "url", "value": sub_url})
    _call(binary, env, "secret_set", {"ref": "node_a", "type": "node", "fields": {
        "protocol": "anytls", "server": "203.0.113.9", "port": "443", "password": "SynthPw-py-canary"}})
    _call(binary, env, "intent_set", {"base_revision": 0, "intent": {
        "schema_version": 1,
        "airports": [{"id": "s1", "role": "standard", "priority": 1, "subscription_ref": "sub_a"}],
        "self_nodes": [{"id": "n1", "region": "HK", "node_ref": "node_a", "mode": "direct", "via": None}],
    }})
