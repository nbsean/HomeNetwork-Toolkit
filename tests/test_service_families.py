# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline release checks with synthetic GeoSiteList messages and no router data."""
from __future__ import annotations

import gzip
import hashlib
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


def copy_preflight(root):
    for script in ("release-version.py", "release_docs.py", "release_notes.py", "audit-release.py",
                   "release-metrics.py", "doc-screenshots.Dockerfile", "capture-doc-screenshots.js"):
        (root / "scripts").mkdir(exist_ok=True)
        shutil.copyfile(ROOT / "scripts" / script, root / "scripts" / script)
    for ui in (Path("homenet-web/tests/ui"), Path("tests/ui")):
        (root / ui).mkdir(parents=True, exist_ok=True)
        for name in ("package.json", "package-lock.json"):
            shutil.copyfile(ROOT / ui / name, root / ui / name)


class Preflight(unittest.TestCase):
    def test_browser_pin_mismatch(self):
        release.verify_browser(ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_preflight(root)
            path = root / "scripts/doc-screenshots.Dockerfile"
            path.write_text("FROM mcr.microsoft.com/playwright:v1.0.0-noble@sha256:" + "0" * 64)
            with self.assertRaisesRegex(SystemExit, "Playwright version mismatch"):
                release.verify_browser(root)

    def test_second_ui_lock_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_preflight(root)
            path = root / "tests/ui/package-lock.json"
            data = json.loads(path.read_bytes())
            data["packages"]["node_modules/playwright-core"]["version"] = "0.0.1"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(SystemExit, "version mismatch in tests/ui"):
                release.verify_browser(root)

    def test_release_python_minimum(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_preflight(root)
            release.verify_release_python(root)
            path = root / "scripts/release_notes.py"
            path.write_text("x: str | None = None\n")
            with self.assertRaisesRegex(SystemExit, "annotations import in release_notes"):
                release.verify_release_python(root)
            path.write_text("from __future__ import annotations\nmatch x:\n    case _: pass\n")
            with self.assertRaisesRegex(SystemExit, "3.9 syntax"):
                release.verify_release_python(root)

    def test_installed_runtime_must_match_before_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_preflight(root)
            ui = root / "homenet-web/tests/ui"
            pin = json.loads((ui / "package.json").read_bytes())["devDependencies"]["@playwright/test"]
            modules = ui / "node_modules"
            for name in ("@playwright/test", "playwright", "playwright-core"):
                directory = modules / name
                directory.mkdir(parents=True)
                pkg = directory / "package.json"
                pkg.write_text(json.dumps({"version": pin}))
            index = modules / "@playwright/test/index.js"
            index.write_text("exports.chromium={launch:async()=>({version:()=> '123',close:async()=>{}})}")
            def runtime(version):
                (modules / "playwright-core/browsers.json").write_text(json.dumps(
                    {"browsers": [{"name": "chromium-headless-shell", "browserVersion": version}]}))
                return subprocess.run(["node", "scripts/capture-doc-screenshots.js", "--check-runtime"],
                                      cwd=root, capture_output=True, text=True)
            result = runtime("123")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Chromium runtime", runtime("124").stderr)
            pkg.write_text('{"version":"1.0.0"}')
            self.assertIn("playwright-core runtime", runtime("123").stderr)

    def test_screenshot_trigger_covers_inputs(self):
        workflow = (ROOT / ".github/workflows/doc-screenshots.yml").read_text(encoding="utf-8")
        for source in ("contracts/README.md", "homenet-web/tests/paths.js", "homenet-web/www/**",
                       "homenet-web/tests/ui/stub/**", "scripts/release_notes.py"):
            self.assertIn(f"      - '{source}'", workflow)
        services = workflow.split("\n  services:\n", 1)[1]
        for field in ("github.event.pull_request.base.sha", "fetch-depth: 2", "--service-base",
                      "--service-summary", "GITHUB_STEP_SUMMARY"):
            self.assertIn(field, services)
        self.assertNotIn("upload-artifact", services)

    def test_only_transient_fetches_retry(self):
        import io
        def failure(code, headers):
            return release.urllib.error.HTTPError("https://example.org", code, "test", headers, None)
        with patch.object(release.time, "sleep") as delay:
            with patch.object(release.urllib.request, "urlopen", side_effect=[
                    failure(429, {"Retry-After": "3"}), io.BytesIO(b"verified later")]):
                self.assertEqual(release.fetch("https://example.org"), b"verified later")
                delay.assert_called_once_with(3)
            for status, headers, kind in [(403, {}, release.urllib.error.HTTPError),
                                          (403, {"X-RateLimit-Remaining": "0", "Retry-After": "90"}, SystemExit)]:
                with patch.object(release.urllib.request, "urlopen", side_effect=failure(status, headers)) as http:
                    with self.assertRaises(kind):
                        release.fetch("https://example.org")
                    self.assertEqual(http.call_count, 1)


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
        copy_preflight(self.root)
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
        self.snapshots = {}
        self.names = ["google", "google-gemini"]
        self.mismatch = False
        shutil.copytree(ROOT / "vps/node-manager", self.root / "vps/node-manager")
        web = self.root / release.ROUTES
        shutil.copytree(ROOT / "homenet-web/assets", web.parent, ignore=shutil.ignore_patterns("node_modules"))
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
        self.assertTrue(url.endswith("/geosite.dat"))
        requested = url.split("/")[-2]
        if requested != self.commit:
            return self.snapshots[requested]
        self.snapshots.setdefault(requested, self.data)
        return self.data

    def invoke(self, *flags):
        with patch.object(sys, "argv", ["release-version.py", *map(str, flags)]):
            release.main()

    def test_arm64_warning_written_with_service_snapshot(self):
        limits = self.root / release.LIMITS
        limits.write_text("# v4.0.4 shipped 99 B. Update the baseline only at release.\n"
                          "WARN_FREE_BYTES=32\nGO_BIN_WARN_ARM64=101\nGO_BIN_HARD=200\n")
        (self.root / ".git").mkdir()
        run = subprocess.check_output

        def command(args, **kwargs):
            if args[-1] == "--base-tag":
                return "v4.0.4\n"
            return run(args, **kwargs)

        with patch.object(subprocess, "check_output", side_effect=command):
            self.invoke("--write")
            self.assertIn("GO_BIN_WARN_ARM64=131\nGO_BIN_HARD=200", limits.read_text())
            os.utime(limits, (1700000000, 1700000000))
            self.invoke("--write")
            self.assertEqual(limits.stat().st_mtime, 1700000000)
        with self.assertRaisesRegex(SystemExit, "roll back"):
            release.arm64_limits(limits.read_text(), "v4.0.2")
        with patch.object(release, "fetch", return_value=b"bad"):
            with self.assertRaisesRegex(SystemExit, "checksum"):
                release.arm64_limits(limits.read_text(), "v4.0.5")

    def test_manager_rebuild_changes_only_when_needed(self):
        self.invoke("--write")
        script = self.root / "vps/node-manager.sh"
        os.utime(script, (1700000000, 1700000000))
        self.invoke("--write")
        self.assertEqual(script.stat().st_mtime, 1700000000)
        section = self.root / "vps/node-manager/exports.py"
        with section.open("ab") as f:
            f.write(b"# test assembly\n")
        with self.assertRaisesRegex(SystemExit, "vps/node-manager.sh"):
            self.invoke()
        self.invoke("--write")
        self.assertIn(b"# test assembly", script.read_bytes())

    def test_public_preview_is_local_and_keeps_previous_report_on_error(self):
        self.invoke("--write")
        targets = [self.lock, self.table, self.root / release.NAMES, self.root / release.BUNDLE]
        prior = [p.read_bytes() for p in targets]
        path = self.root / "preview.json"
        self.invoke("--service-preview", path)
        self.assertEqual(json.loads(path.read_bytes())["changes"], [])
        self.commit = "2" * 40
        self.data = snapshot("extra.google.example")
        self.invoke("--service-preview", path)
        report = json.loads(path.read_bytes())
        self.assertEqual(report["version"], 2)
        self.assertEqual(report["before"], json.loads(prior[0])["source_sha256"])
        self.assertEqual(report["after"], release.digest(self.data))
        self.assertEqual(report["changes"][1]["added"], {"count": 1, "examples": [".extra.google.example"]})
        self.invoke("--service-preview", path, "--services", "google-gemini")
        saved = path.read_bytes()
        self.assertEqual([r["id"] for r in json.loads(saved)["changes"]], ["google-gemini"])
        os.utime(path, (1700000000, 1700000000))
        self.invoke("--service-preview", path, "--services", "google-gemini")
        self.assertEqual(path.stat().st_mtime, 1700000000)
        for flags in [("--services", "missing"), ("--services", "google", "google"),
                      ("--write",), ("--write-web",), ("--check-services",)]:
            with self.assertRaises(SystemExit):
                self.invoke("--service-preview", path, *flags)
        self.snapshots["1" * 40] = b"damaged"
        with self.assertRaisesRegex(SystemExit, "Base service input SHA-256 mismatch"):
            self.invoke("--service-preview", path)
        self.assertEqual(path.read_bytes(), saved)
        self.assertEqual(prior, [p.read_bytes() for p in targets])

    def test_public_preview_refuses_other_files(self):
        for name in ("unrelated.json", "example.dat"):
            path = self.root / name
            path.write_bytes(b"{}")
            with self.assertRaises(SystemExit):
                self.invoke("--service-preview", path)
            self.assertEqual(path.read_bytes(), b"{}")

    def test_service_summary_at_write_and_pr_replay(self):
        self.invoke("--write")
        base, summary = self.root / "base", self.root / "summary.md"
        for name in (release.LOCK, release.NAMES):
            (base / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.root / name, base / name)
        old_lock = self.lock.read_bytes()
        self.commit = "2" * 40
        self.data = snapshot("extra.google.example")
        self.invoke("--write", "--service-summary", summary)
        self.assertEqual(old_lock, self.lock.read_bytes())
        self.assertIn("未更新锁定快照", summary.read_text(encoding="utf-8"))
        self.commit = "3" * 40
        self.data = snapshot("outside.example")
        (self.root / "VERSION").write_text("4.0.6\n")
        self.invoke("--write", "--service-summary", summary)
        text = summary.read_text(encoding="utf-8")
        self.assertIn("本次锁定", text)
        self.assertIn("| google-gemini | 1 | 0 |", text)
        self.assertNotIn(".example", text)
        self.assertNotIn("| google |", text)
        os.utime(summary, (1700000000, 1700000000))
        self.invoke("--check-services", "--service-base", base, "--service-summary", summary)
        self.assertEqual(summary.stat().st_mtime, 1700000000)
        self.invoke("--write", "--service-summary", summary)
        self.assertEqual(summary.stat().st_mtime, 1700000000)
        unchanged = self.root / "unchanged.md"
        self.invoke("--check-services", "--service-base", self.root, "--service-summary", unchanged)
        self.assertFalse(unchanged.exists())
        with self.assertRaisesRegex(SystemExit, "Removed service"):
            release.service_summary(base, b"google\n", snapshot(), True)
        self.snapshots["1" * 40] = b"corrupt"
        with self.assertRaisesRegex(SystemExit, "Base service input SHA-256"):
            self.invoke("--check-services", "--service-base", base, "--service-summary", summary)
        self.assertEqual(summary.stat().st_mtime, 1700000000)

    def test_service_summary_no_changes_or_failed_upgrade(self):
        self.invoke("--write")
        saved = self.table.read_bytes(), self.lock.read_bytes()
        report = self.root / "summary.md"
        self.commit = "2" * 40
        self.data = snapshot() + site("unrelated", "other.invalid")
        self.invoke("--write", "--service-summary", report)
        self.assertFalse(report.exists())
        self.commit = "3" * 40
        self.data = snapshot("outside.example")
        report.write_text("existing file")
        with self.assertRaisesRegex(SystemExit, "Refusing"):
            self.invoke("--write", "--service-summary", report)
        self.assertEqual(report.read_text(), "existing file")
        self.assertEqual(saved, (self.table.read_bytes(), self.lock.read_bytes()))
        self.screens.side_effect = RuntimeError("capture failed")
        with self.assertRaisesRegex(RuntimeError, "capture failed"):
            self.invoke("--write", "--service-summary", report)
        self.assertEqual(report.read_text(), "existing file")

    def test_business_catalog_only_accepts_the_complete_compiler_table(self):
        path = self.root / "internal/compiler/business.go"
        source = path.read_text(encoding="utf-8")
        row = '\t{"sk_reject", "domain", "domainset/reject"},\n'
        self.assertIn(row, source)
        with patch.object(release, "fetch", side_effect=self.fetch) as fetch:
            release.verify_business_sources()
            self.assertEqual(fetch.call_count, 6)  # Five Sukka lists and Steam China.
        for label, bad in {
            "missing": source.replace(row, ""),
            "duplicate": source.replace(row, row + row),
            "unknown": source.replace(row, row.replace("sk_reject", "sk_other")),
            "unparsed": source.replace(row, row + "\tunexpectedProvider,\n"),
            "outside table": source.replace(row, "") + row,
            "duplicate table": source + "\nvar sukka = providerTable{\n" + row + "}\n",
            "wrong base": source.replace("ruleset.skk.moe", "example.invalid"),
        }.items():
            with self.subTest(label=label), patch.object(release, "fetch") as fetch:
                path.write_text(bad, encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, "Review business provider catalog"):
                    release.verify_business_sources()
                fetch.assert_not_called()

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

    def test_preview_removed_service_without_mutating_inputs(self):
        self.invoke("--write")
        inputs = [self.lock, self.table, *(self.root / name for name in (
            release.NAMES, release.REVISION, release.ROUTES, release.CATALOG, release.BUNDLE))]
        before = [f.read_bytes() for f in inputs]
        self.commit = "2" * 40
        self.names = ["google", "replacement"]
        self.data = (site("google", "google.example", "parent.example", "third.example")
                     + site("replacement", "ai.google.example") + site("category-ads-all", "ads.example"))
        report = self.root / "impact.json"
        def preview(*extra):
            with patch.object(sys, "argv", ["release-version.py", "--rule-impact", str(report), *extra]):
                release.main()
        preview()
        data = json.loads(report.read_bytes())
        self.assertEqual(data["removed"], ["google-gemini"])
        self.assertEqual(data["added"], ["replacement"])
        self.assertEqual(data["related"], ["google", "google-gemini", "replacement"])
        stamp = report.stat().st_mtime_ns
        preview()
        self.assertEqual(report.stat().st_mtime_ns, stamp)
        with self.assertRaisesRegex(SystemExit, "Removed service"):
            preview("--write")
        self.mismatch = True
        with self.assertRaisesRegex(SystemExit, "builds differ"):
            preview()
        self.assertEqual([f.read_bytes() for f in inputs], before)
        self.assertEqual(report.stat().st_mtime_ns, stamp)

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
        # Both index widths, surrogate pairs, reserved markers, overlapping
        # phrases and integer keys (JS enumerates those in numeric order).
        label = 'DATA_EN / " ' + chr(96) + ' 🎧 ' + ''.join(chr(0x4E00 + i) for i in range(960))
        # Split this surrogate pair exactly at the loader's 8 KiB boundary.
        pad = 'x' * (4095 - len('[{"pad":"')) + '🎧'
        messages = {"pad": pad, "titles": {"wide": label, "ascii": "DATA_B91",
                                           "9": '打开页面 / 打开', "1": '关闭页面 / 打开'}}
        markup = {"a": ['<b title="打开">关闭</b>', '\0\1\2\ue000\ue001\uf8ff', '\\ue000']}
        en = {"打开": "open", "打开页面": "open page", "关闭页面": "close page",
              "关闭": "close", "未引用": "unused"}
        source = self.root / "homenet-web/assets/messages.json"
        source.write_bytes(json.dumps(messages).encode())
        source.with_name("markup.json").write_bytes(json.dumps(markup).encode())
        source.with_name("en.json").write_bytes(json.dumps(en).encode())
        self.invoke("--write-web")
        bundle = self.root / release.BUNDLE
        out = subprocess.check_output([
            "node", "-e",
            "let dict; globalThis.HomeNetI18n = {setDict(d) {dict=d}}; require(process.argv[1]);"
            "process.stdout.write(JSON.stringify([HomeNetMessages,HomeNetFragments,dict]));",
            str(bundle),
        ])
        self.assertEqual(json.loads(out), [messages, markup, en])

    def test_selected_domain_deltas_are_local_and_bounded(self):
        old, new = self.root / "base.dat", self.root / "candidate.dat"
        old.write_bytes(snapshot("old.example"))
        new.write_bytes(snapshot(*(chr(97+i) for i in range(11))))
        args = ["node", "scripts/service-families.cjs", str(old), "--domain-diff",
                release.NAMES, str(new), "google-gemini"]
        result = json.loads(subprocess.check_output(args, cwd=self.root))
        self.assertEqual(result["version"], 2)
        self.assertEqual(result["before"], hashlib.sha256(old.read_bytes()).hexdigest())
        row, = result["changes"]
        self.assertEqual(row["added"]["count"], 11)
        self.assertEqual(len(row["added"]["examples"]), 10)
        self.assertEqual(row["removed"], {"examples": [".old.example"], "count": 1})
        out = self.root / "delta.json"
        export = args[:-1] + ["--out", str(out), args[-1]]
        subprocess.check_call(export, cwd=self.root)
        self.assertEqual(json.loads(out.read_bytes()), result)
        stamp = out.stat().st_mtime_ns
        subprocess.check_call(export, cwd=self.root)
        self.assertEqual(out.stat().st_mtime_ns, stamp)
        self.assertNotEqual(subprocess.run(export + [args[-1]], cwd=self.root, capture_output=True).returncode, 0)
        new.write_bytes(snapshot("new.example") + site("google", "bad.example"))
        self.assertNotEqual(subprocess.run(export, cwd=self.root, capture_output=True).returncode, 0)
        new.write_bytes(site("google", "missing.example"))
        self.assertNotEqual(subprocess.run(export, cwd=self.root, capture_output=True).returncode, 0)
        self.assertEqual(json.loads(out.read_bytes()), result)
        new.write_bytes(old.read_bytes())
        subprocess.check_call(export, cwd=self.root)
        self.assertEqual(json.loads(out.read_bytes())["changes"][0]["removed"]["count"], 0)
        out.write_text("{}")
        self.assertNotEqual(subprocess.run(export, cwd=self.root, capture_output=True).returncode, 0)
        self.assertEqual(out.read_text(), "{}")
        self.assertFalse(self.table.exists())
        new.write_bytes(b"bad")
        self.assertNotEqual(subprocess.run(args, cwd=self.root, capture_output=True).returncode, 0)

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
        affected = release.rule_impact((self.root / release.NAMES).read_bytes(),
                                       self.table.read_bytes() + b"\n!google @ads @domestic\n")
        self.assertEqual(affected["related"], ["@ads", "@domestic", "google"])
        self.assertEqual(before, [p.read_bytes() for p in files])

    def test_catalog_matches_both_sources_and_is_not_rewritten(self):
        self.invoke("--write")
        packed = self.root / release.CATALOG
        expected = (self.root / release.NAMES).read_bytes() + b"\0" + self.table.read_bytes()
        self.assertEqual(gzip.decompress(packed.read_bytes()), expected)
        stamp = packed.stat().st_mtime_ns
        self.invoke("--write")
        self.assertEqual(stamp, packed.stat().st_mtime_ns)
        packed.write_bytes(b"bad")
        with self.assertRaisesRegex(SystemExit, "service_catalog.gz"):
            self.invoke("--check-services")
        self.assertEqual(packed.read_bytes(), b"bad")
        for bad in (b"", b"x\0y", b"a" * 65536):
            with self.assertRaises(ValueError):
                release.pack_catalog(bad, b"x")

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
