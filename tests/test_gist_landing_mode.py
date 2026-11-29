#!/usr/bin/env python3
"""Regression tests for Gist self-host node template and optional gist_landing_url provider mode."""

from __future__ import annotations

import os
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN_TPL = os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml")
SECRETS_TPL = os.path.join(REPO_ROOT, "openclash", "secrets.example.yaml")
GIST_NODE_TPL = os.path.join(REPO_ROOT, "openclash", "gist-self-host.example.yaml")


SYNTH_UUID = "-".join(["22222222", "3333", "4444", "8555", "666666666666"])
SYNTH_PUBKEY = "J" * 43


class TestGistLandingTransition(unittest.TestCase):
    def test_templates_exist_lf_only_and_align_with_singbox_fields(self):
        for p in (SECRETS_TPL, GIST_NODE_TPL):
            self.assertTrue(os.path.isfile(p))
            with open(p, "rb") as f:
                self.assertNotIn(b"\r", f.read(), f"CRLF detected in {p}")

        with open(SECRETS_TPL, "r", encoding="utf-8") as f:
            stxt = f.read()
        for kw in ("600", "LF", "short_id", "gist_landing_url", "controller_secret", "subscriptions", "vps_nodes"):
            self.assertIn(kw, stxt)

        with open(GIST_NODE_TPL, "r", encoding="utf-8") as f:
            gtxt = f.read()
        for kw in (
            "proxies:",
            "type: vless",
            "server:",
            "port:",
            "uuid:",
            "flow: xtls-rprx-vision",
            "servername:",
            "public-key:",
            "short-id:",
            "client-fingerprint: chrome",
            "udp: true",
            'dialer-proxy: "🚀 机场跳板"',
        ):
            self.assertIn(kw, gtxt)

if __name__ == "__main__":
    unittest.main()
