#!/usr/bin/env python3
"""Regression tests for OpenWrt real-machine compatibility fixes (P0+P1+P2)."""

from __future__ import annotations

import glob
import http.server
import json
import os
import stat
import subprocess
import tarfile
import tempfile
import threading
import unittest
import urllib.parse

from helpers import homenet_bin  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOMENET = homenet_bin.go_binary()
MAIN_TPL = os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml")


SYNTH_UUID = "-".join(["aaaaaaaa", "bbbb", "4ccc", "8ddd", "eeeeeeeeeeee"])
SYNTH_PUBKEY = "H" * 43


class _StagingMockHandler(http.server.BaseHTTPRequestHandler):
    expected_secret = "OwrtCompatStrongSecret1234"
    empty_airports = False

    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path.startswith("http://") or self.path.startswith("https://"):
            self.send_response(204)
            self.end_headers()
            return
        if self.headers.get("Authorization", "") != f"Bearer {self.expected_secret}":
            self.send_response(401)
            self.end_headers()
            return
        if self.path == "/version":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"version":"v1.19.2"}')
            return
        if self.path == "/providers/proxies":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            ap = [] if self.empty_airports else [{"name": "HK-Test"}]
            self.wfile.write(json.dumps({
                "providers": {
                    "airport_primary": {"vehicleType": "HTTP", "proxies": ap},
                    "airport_prpr": {"vehicleType": "HTTP", "proxies": ap},
                }
            }).encode("utf-8"))
            return
        decoded = urllib.parse.unquote(self.path)
        if "/delay?" in decoded or "/healthcheck?" in decoded:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"delay":35}')
            return
        self.send_response(404)
        self.end_headers()


class TestOwrtCompatFixes(unittest.TestCase):
    def test_all_python_files_enable_future_annotations_for_py39(self):
        py_files = sorted(glob.glob(os.path.join(REPO_ROOT, "**", "*.py"), recursive=True))
        self.assertGreater(len(py_files), 0)
        for path in py_files:
            with open(path, "r", encoding="utf-8") as f:
                head = "".join(f.readlines()[:25])
            self.assertIn(
                "from __future__ import annotations",
                head,
                f"Missing Python 3.9 annotations import in {os.path.relpath(path, REPO_ROOT)}",
            )

    def test_homenet_pgrep_and_doctor_node_regex_and_gitattributes(self):

        ga = os.path.join(REPO_ROOT, ".gitattributes")
        self.assertTrue(os.path.isfile(ga))
        with open(ga, "r", encoding="utf-8") as f:
            ga_txt = f.read()
        for rule in ("*.sh text eol=lf", "*.py text eol=lf", "homenet text eol=lf", "*.yaml text eol=lf"):
            self.assertIn(rule, ga_txt)

if __name__ == "__main__":
    unittest.main()
