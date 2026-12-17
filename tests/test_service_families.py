# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline release checks with synthetic GeoSiteList messages and no router data."""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release_version", ROOT / "scripts/release-version.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


def field(tag, data):
    # All fields in these tiny fixtures fit in one length byte.
    assert len(data) < 128
    return bytes([tag * 8 + 2, len(data)]) + data


def site(name, *domains):
    payload = field(1, name.encode())
    for domain in domains:
        payload += field(2, b"\x08\x02" + field(2, domain.encode()))
    return field(1, payload)


def snapshot(*extra):
    return (site("google", "google.example", "parent.example", "third.example")
            + site("google-gemini", "ai.google.example", *extra)
            + site("category-ads-all", "ads.example"))


class AssetNotices(unittest.TestCase):
    def test_packaged_asset_notices_match_release(self):
        notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_bytes()
        heading = b"## Service selector assets"
        self.assertEqual(notices.count(heading), 1)
        self.assertEqual((ROOT / "homenet-web/assets/NOTICE.md").read_bytes(),
                         notices[notices.index(heading):])


class ServiceRelease(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("scripts/service-families.cjs", release.LOCK, "internal/compiler/business.go", "internal/compiler/tables.go"):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, self.root / name)
        self.table = self.root / release.FAMILIES
        self.table.parent.mkdir(parents=True)
        (self.table.parent / "service_names.txt").write_bytes(b"google\ngoogle-gemini\n")
        (self.root / "VERSION").write_bytes(b"4.0.5\n")
        self.lock = self.root / release.LOCK
        self.commit = "1" * 40
        self.data = snapshot()
        self.names = ["google", "google-gemini"]
        self.mismatch = False
        web = self.root / release.ROUTES
        shutil.copytree(ROOT / "homenet-web/assets", web.parent)
        (self.root / release.BUNDLE).parent.mkdir(parents=True)
        web.write_text('[["test", "google google-gemini"]]')
        self.screens = self.enterContext(patch.object(release, "screenshots", return_value={}))
        self.enterContext(patch.object(release, "ROOT", self.root))
        self.enterContext(patch.object(release, "targets", return_value=[]))
        self.enterContext(patch.object(release, "documentation", return_value={}))
        self.enterContext(patch.object(release, "fetch", side_effect=self.fetch))

    def fetch(self, url):
        if url.startswith("https://ruleset.skk.moe/Clash/"):
            if "/non_ip/" in url:
                return b"DOMAIN,first.example\nDOMAIN-SUFFIX,second.example\n"
            return b"first.example\n+.second.example\n"
        if url.endswith("/steam@cn.mrs"):
            return bytes.fromhex("28b52ffd") + bytes(24)

        if "/commits/" in url:
            version = "other" if self.mismatch and url.endswith("/meta") else "same"
            return json.dumps({"sha": self.commit, "commit": {"message": version}}).encode()
        if "/git/trees/" in url:
            rows = [{"path": k, "type": "tree", "sha": self.commit} for k in ("geo", "geosite")]
            rows.extend({"path": k + ".mrs", "type": "blob"}
                        for k in self.names + ["cn", "category-ads-all", "google@cn"])
            return json.dumps({"tree": rows, "truncated": False}).encode()
        self.assertTrue(url.endswith("/" + self.commit + "/geosite.dat"))
        return self.data

    def invoke(self, flag):
        with patch.object(sys, "argv", ["release-version.py", flag]):
            release.main()

    def test_business_sources_reject_unsafe_or_empty_input(self):
        self.invoke("--write")
        before = self.table.read_bytes(), self.lock.read_bytes()
        for data in (b"IP-CIDR,192.0.2.0/24", b"# empty", b"<html>"):
            with patch.object(release, "fetch", return_value=data), self.assertRaises(SystemExit):
                release.verify_business_sources()
        self.assertEqual(before, (self.table.read_bytes(), self.lock.read_bytes()))

    def test_catalog_changes_are_coordinated(self):
        self.invoke("--write")
        self.commit = "2" * 40
        self.names.append("example")
        self.data += site("example", "example.org")
        self.invoke("--write")
        self.invoke("--check-services")
        self.assertIn(["新增服务", "example"], json.loads((self.root / release.ROUTES).read_bytes()))
        self.assertEqual((self.root / release.REVISION).read_text().strip(), self.commit)
        self.commit = "3" * 40
        self.mismatch = True
        with self.assertRaisesRegex(SystemExit, "builds differ"):
            self.invoke("--write")
        self.mismatch = False
        self.names.pop()
        with self.assertRaisesRegex(SystemExit, "Removed service"):
            self.invoke("--write")
        self.assertIn("example", (self.root / release.NAMES).read_text())

    def test_web_only_is_offline_and_idempotent(self):
        self.invoke("--write")
        with patch.object(release, "fetch", side_effect=AssertionError("unexpected network")):
            output = self.root / release.BUNDLE
            before = output.read_bytes()
            output.write_bytes(b"stale")
            self.invoke("--write-web")
            self.assertEqual(output.read_bytes(), before)
            stamp = output.stat().st_mtime_ns
            self.invoke("--write-web")
            self.assertEqual(output.stat().st_mtime_ns, stamp)

    def test_offline_labels_round_trip_in_the_shipped_decoder(self):
        # Exercise both index widths, surrogate pairs and JS delimiters.
        label = 'DATA_EN / " ' + chr(96) + ' 🎧 ' + ''.join(chr(0x4E00 + i) for i in range(960))
        messages = {"titles": {"wide": label, "ascii": "DATA_B91"}}
        source = self.root / "homenet-web/assets/messages.json"
        source.write_bytes(json.dumps(messages).encode())
        self.invoke("--write-web")
        bundle = self.root / release.BUNDLE
        out = subprocess.check_output([
            "node", "-e",
            "globalThis.HomeNetI18n = {setDict() {}}; require(process.argv[1]);"
            "process.stdout.write(JSON.stringify(globalThis.HomeNetMessages));",
            str(bundle),
        ])
        self.assertEqual(json.loads(out), messages)

    def test_rule_impact_is_read_only(self):
        self.invoke("--write")
        self.commit = "2" * 40
        self.names.append("example")
        self.data = snapshot("outside.example") + site("example","example.org")
        files = [self.table,self.lock,self.root / release.NAMES,self.root / release.BUNDLE]
        before = [p.read_bytes() for p in files]
        out = self.root / "rules.json"
        with patch.object(sys, "argv", ["release-version.py", "--rule-impact", str(out)]):
            release.main()
        result = json.loads(out.read_bytes())
        self.assertIn("example", result["added"])
        self.assertIn("google-gemini", result["related"])
        self.assertEqual(before, [p.read_bytes() for p in files])

    def test_refresh_and_replay(self):
        self.invoke("--write")
        self.assertIn("google google-gemini\n", self.table.read_text())
        self.invoke("--check-services")
        before = self.lock.read_bytes()
        self.commit = "2" * 40
        self.data = snapshot("other.google.example")
        for path in (self.table, self.lock):
            os.utime(path, (1700000000, 1700000000))
        self.invoke("--write")
        for path in (self.table, self.lock):
            self.assertEqual(path.stat().st_mtime, 1700000000)
        self.assertEqual(before, self.lock.read_bytes())
        self.commit = "3" * 40
        self.data = snapshot("outside.example")
        self.invoke("--write")
        self.assertNotIn("google google-gemini", self.table.read_text())
        self.assertNotEqual(before, self.lock.read_bytes())
        self.invoke("--check-services")
        self.table.write_bytes(b"stale\n")
        with self.assertRaisesRegex(SystemExit, "service_families.txt"):
            self.invoke("--check-services")
        self.assertEqual(self.table.read_bytes(), b"stale\n")

    def test_invalid_input_and_screenshot_failure_leave_files_untouched(self):
        self.invoke("--write")
        before = self.table.read_bytes(), self.lock.read_bytes()
        self.data = b"bad"
        with self.assertRaisesRegex(SystemExit, "SHA-256"):
            self.invoke("--check-services")
        self.commit = "4" * 40
        self.data = site("google", "google.example")
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke("--write")
        self.data = snapshot("outside.example")
        self.screens.side_effect = RuntimeError("capture failed")
        with self.assertRaisesRegex(RuntimeError, "capture failed"):
            self.invoke("--write")
        self.assertEqual(before, (self.table.read_bytes(), self.lock.read_bytes()))
