# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare operator-facing examples against the checkout, without network access."""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts import release_docs as docs

ROOT = Path(__file__).resolve().parents[1]


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


class DocumentationTest(unittest.TestCase):
    def test_install_examples(self):
        version = read("VERSION").strip()
        for path in ("README.md", "README.en.md", "docs/getting-started.md"):
            with self.subTest(path=path):
                # Include escaped grep expressions, which the release updater cannot rewrite.
                text = read(path).replace(r"\.", ".")
                refs = re.findall(r"(homenet(?:-web)?|luci-app-homenet)_(\d+\.\d+\.\d+)-", text)
                self.assertEqual({name for name, _ in refs}, {"homenet", "homenet-web", "luci-app-homenet"})
                self.assertEqual({v for _, v in refs}, {version})
                self.assertIn("--version v" + version, text)

    def test_contract_version(self):
        version = json.loads(read("contracts/acl-groups.json"))["x-contract-version"]
        for path in ("README.md", "README.en.md", "luci-app-homenet/README.md"):
            with self.subTest(path=path):
                versions = re.findall(r"(?:契约|Contract)\s+(\d+)", read(path))
                self.assertEqual(set(versions), {str(version)})

    def test_web_permissions(self):
        acl = json.loads(read("contracts/acl-groups.json"))
        doc = read("docs/homenet-web.md")
        total = sum(len(group["methods"]) for group in acl["groups"].values())
        self.assertIn(f"共 {total} 个", doc)
        for key, name in acl["packages"]["homenet-web"]["group_names"].items():
            with self.subTest(group=key):
                methods = acl["groups"][key]["methods"]
                rows = [line for line in doc.splitlines() if line.startswith(f"| `{name}`（")]
                self.assertEqual(len(rows), 1)
                self.assertIn(f"{len(methods)}）", rows[0])
                # session.* entries are package extras, not methods of the homenet object.
                actual = re.findall(r"`([a-z_0-9]+)`", rows[0].split("|")[2])
                self.assertCountEqual(actual, methods)

class ReleaseDocumentationTest(unittest.TestCase):
    packages = ("packaging/homenet", "homenet-web", "luci-app-homenet")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.acl = "contracts/acl-groups.json"
        for name in (*docs.INSTALL, docs.CONSOLE, docs.HOME, docs.FEATURES, self.acl,
                     "luci-app-homenet/README.md", *(p + "/build-ipk.sh" for p in self.packages)):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)

    def render(self, version):
        return docs.documentation(self.root, self.packages, version)

    def test_release_and_repeated_render(self):
        current = read("VERSION").strip()
        before = self.render(current)
        for name, data in before.items():
            self.assertEqual(data, (self.root / name).read_bytes())
        major, minor, patch = docs.version_key(current)
        next_version = f"{major}.{minor}.{patch+1}"
        features = self.root / docs.FEATURES
        rows = json.loads(features.read_bytes())
        rows[-1].pop("since", None)
        rows[-1]["after"] = current
        features.write_bytes(json.dumps(rows).encode())
        self.assertIn("待发布", self.render(current)[docs.CONSOLE].decode())
        after = self.render(next_version)
        for path in docs.INSTALL:
            page = after[path].decode()
            self.assertIn("--version v" + next_version, page)
            self.assertEqual(page.count("_" + next_version + "-"), 3)
        self.assertIn("v" + next_version, after[docs.HOME].decode())
        self.assertNotIn("待发布", after[docs.CONSOLE].decode())
        for name, data in after.items():
            (self.root / name).write_bytes(data)
        self.assertNotIn(docs.FEATURES, self.render(next_version))
        later = self.render(f"{major}.{minor}.{patch+2}")
        self.assertEqual(after[docs.CONSOLE], later[docs.CONSOLE])

    def test_permission_change_and_conflict(self):
        version = read("VERSION").strip()
        path = self.root / self.acl
        acl = json.loads(path.read_bytes())
        acl["groups"]["read"]["methods"].append("demo_method")
        path.write_bytes(json.dumps(acl).encode())
        changed = self.render(version)
        self.assertIn(b"`demo_method`", changed[docs.CONSOLE])
        self.assertEqual([n for n, b in changed.items() if b != (self.root / n).read_bytes()], [docs.CONSOLE])
        acl["groups"]["admin"]["methods"].append("demo_method")
        path.write_bytes(json.dumps(acl).encode())
        with self.assertRaisesRegex(ValueError, "duplicate method"):
            self.render(version)

    def test_missing_or_nested_markers_stop_generation(self):
        for body in ("", "<!-- release:acl -->", "<!-- release:acl --><!-- release:install --><!-- /release:acl -->",
                     "<!-- release:acl --><!-- /release:acl -->" * 2):
            with self.assertRaises(ValueError):
                docs.block(body, "acl", "new")
