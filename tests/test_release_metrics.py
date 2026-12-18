# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline checks for release comparison inputs and artifact boundaries."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("metrics", ROOT / "scripts/release-metrics.py")
metrics = importlib.util.module_from_spec(spec)
spec.loader.exec_module(metrics)


class ReleaseMetrics(unittest.TestCase):
    def test_prior_release_on_main_only(self):
        with tempfile.TemporaryDirectory() as temp:
            def git(*args):
                subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                                "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
                               cwd=temp, check=True, capture_output=True)

            git("init", "-b", "dev")
            git("commit", "--allow-empty", "-m", "shared")
            git("tag", "v4.3.0")
            git("switch", "-c", "main")
            git("commit", "--allow-empty", "-m", "main only")
            git("tag", "v4.5.0")
            git("switch", "dev")
            self.assertEqual(metrics.base_tag("4.6.0", temp), "v4.3.0")
            git("update-ref", "refs/remotes/origin/main", "main")
            self.assertEqual(metrics.base_tag("4.6.0", temp), "v4.5.0")
            git("tag", "v4.6.0")
            self.assertEqual(metrics.base_tag("4.6.0", temp), "v4.5.0")

    def test_numeric_previous_version(self):
        tags = ["v4.8.0", "v4.10.2", "v4.10.3-rc1", "v4.10.10", "v4.010.0", "v5.0.0", "v4.9.9"]
        self.assertEqual(metrics.stable("4.10.3", tags), "v4.10.2")
        self.assertEqual(metrics.stable("4.10.2", tags), "v4.10.2")
        self.assertEqual(metrics.stable("4.5.0", []), "")
        with self.assertRaises(ValueError):
            metrics.stable("4.10.2-rc1", tags)

    def test_missing_and_invalid_samples(self):
        self.assertEqual(metrics.stats(list(range(1, 21))), {"median": 10.5, "p95": 19, "max": 20})
        for bad in ([2] * 19, [0] * 20, [True] * 20, ["12"] * 20):
            with self.assertRaises(ValueError):
                metrics.stats(bad)

    def test_minimum_report_and_comparison(self):
        digest = hashlib.sha256(b"fixture").hexdigest()
        run = {"samples": {}, "fixture": digest}
        builds = {}
        for k in ("current", "previous"):
            builds[k] = {"version": "4.5.1" if k == "current" else "4.5.0",
                         "bytes": {"homenet arm64": 110 if k == "current" else 120}}
            run["samples"][k] = [{"us": [100] * 20, "rss": [500] * 20, "debug": "never-print"}] * 3
            result = metrics.summarize(builds, run)
            self.assertNotIn("never-print", json.dumps(result))
            caps = {"GO_BIN_HARD": 130, "GO_BIN_WARN_ARM64": 100, "WARN_FREE_BYTES": 5}
            text = metrics.markdown(result, caps)
            self.assertIn(digest, text)
            self.assertIn("预警", text)
            self.assertIn("无历史基线" if k == "current" else "120 | 110 | -10 | 20", text)

        self.assertIn("125 B", text)
        for size, over in [(125, False), (126, True)]:
            result["current"]["bytes"]["homenet arm64"] = size
            self.assertEqual("主程序超过预警线" in metrics.markdown(result, caps), over)

    def test_check_manifest_before_payload(self):
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            (d / "homenet-web_4.5.0-1_all.ipk").touch()
            (d / "sha256sums").write_text("0" * 64 + "  homenet_4.5.0-1_aarch64_generic.ipk\n")
            (d / "homenet_4.5.0-1_aarch64_generic.ipk").write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "checksum"):
                metrics.read_build(d, d / "program")
            self.assertFalse((d / "program").exists())

    def test_no_rewrite_or_public_attachment(self):
        with tempfile.TemporaryDirectory() as temp:
            f = Path(temp) / "out"
            metrics.save(f, "v1")
            os.utime(f, (1700000000, 1700000000))
            metrics.save(f, "v1")
            self.assertEqual(f.stat().st_mtime, 1700000000)
            metrics.save(f, "v2")
            self.assertEqual(f.read_text(), "v2")
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf8")
        self.assertLess(workflow.index("A == B"), workflow.index("--base-tag"))
        self.assertIn("--network none", workflow.split("--base-tag", 1)[1])
        self.assertIn('--user "$(id -u):$(id -g)"', workflow)
        self.assertEqual(workflow.count('"${runner[@]}"'), 2)
        self.assertNotIn("metrics.", workflow.split("\n  draft:\n", 1)[1])
        self.assertNotIn("release-metrics", (ROOT / "scripts/release-build.sh").read_text())
