# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the installer with real curl and loopback-only connections."""
from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer


SOURCE = (Path(__file__).resolve().parents[1] / "scripts/install-openwrt.sh").read_text(encoding="utf-8")
FUNCTION = SOURCE[SOURCE.index("curl_github() {"):SOURCE.index("resolve_latest_tag() {")]
HARNESS = r"""
set -eu
CURL_CFG=""
has_env_proxy() { return 1; }
setup_openclash_proxy() {
  PROXY=fixture
  CURL_CFG=fixture
  echo switch
}
curl() {
  if [ "$1" = -K ]; then echo proxy; return 0; fi
  command curl -q --noproxy '*' "$@"
}
""" + FUNCTION + 'curl_github "$1" -fsS "$2"\n'


def fetch(dest, url):
    return subprocess.run(["sh", "-c", HARNESS, "test", str(dest), url],
                          capture_output=True, text=True, timeout=23, check=True,
                          env={"PATH": os.environ["PATH"], "LC_ALL": "C"})


class InstallerTransport(unittest.TestCase):
    def test_stalled_tls_switches_after_one_connection(self):
        # A listening socket accepts TCP but never answers the TLS handshake.
        with socket.socket() as sock, tempfile.TemporaryDirectory() as tmp:
            sock.bind(("127.0.0.1", 0))
            sock.listen(4)
            start = time.monotonic()
            result = fetch(Path(tmp) / "out", f"https://127.0.0.1:{sock.getsockname()[1]}/")
            elapsed = time.monotonic() - start
            self.assertIn("curl: (28)", result.stderr)
            self.assertEqual(result.stdout.splitlines(), ["switch", "proxy"])
            self.assertGreaterEqual(elapsed, 7)
            self.assertLess(elapsed, 15)
            sock.setblocking(False)
            sock.accept()[0].close()
            with self.assertRaises(BlockingIOError):
                sock.accept()

    def test_truncated_body_restarts_direct_without_proxy(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                requests.append(self.headers.get("Range"))
                self.send_response(200)
                self.send_header("Content-Length", "8")
                self.end_headers()
                self.wfile.write(b"bad" if len(requests) == 1 else b"complete")

        with HTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as tmp:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                dest = Path(tmp) / "asset"
                result = fetch(dest, f"http://127.0.0.1:{server.server_port}/")
                self.assertIn("curl: (18)", result.stderr)
                self.assertEqual(requests, [None, None])
                self.assertEqual(dest.read_bytes(), b"complete")
                self.assertEqual(result.stdout, "")
            finally:
                server.shutdown()
                thread.join()
