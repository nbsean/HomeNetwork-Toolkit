# SPDX-License-Identifier: GPL-3.0-or-later
"""v2.4.0: Installed-Size of every router package is the uncompressed byte size
of its data.tar.gz, as OpenWrt's scripts/ipkg-build writes it (opkg divides it
by 1024 for its free-space check). The scripts wrote the disk usage in KiB before, so opkg
saw a 5 MiB package as 5 KiB, and the value depended on the build filesystem."""

from __future__ import annotations

import gzip
import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = ("packaging/homenet/build-ipk.sh", "homenet-web/build-ipk.sh", "luci-app-homenet/build-ipk.sh")


def _member(tar: tarfile.TarFile, name: str) -> bytes:
    for cand in (name, "./" + name):
        try:
            f = tar.extractfile(cand)
        except KeyError:
            continue
        if f is not None:
            return f.read()
    raise KeyError(name)


class TestInstalledSize(unittest.TestCase):
    def test_scripts_follow_ipkg_build(self) -> None:
        for rel in SCRIPTS:
            with self.subTest(script=rel):
                s = open(os.path.join(ROOT, rel), encoding="utf-8").read()
                self.assertNotIn("du -s", s)
                data = s.find('pack "$work_dir/data.tar.gz"')
                size = s.find('installed_size=$(gzip -dc "$work_dir/data.tar.gz" | wc -c')
                control = s.find('pack "$work_dir/control.tar.gz"')
                self.assertTrue(0 <= data < size < control, "data.tar.gz, then its size, then control.tar.gz")

    def test_built_packages_carry_the_uncompressed_data_size(self) -> None:
        if not shutil.which("sh") or not shutil.which("tar") or not shutil.which("gzip"):
            self.skipTest("sh, tar and gzip are required")
        # the Go package needs a built binary; the two script-only packages are built here
        for rel in ("homenet-web/build-ipk.sh", "luci-app-homenet/build-ipk.sh"):
            with self.subTest(script=rel), tempfile.TemporaryDirectory() as out:
                p = subprocess.run(["sh", os.path.join(ROOT, rel), out], capture_output=True, text=True, timeout=180, cwd=ROOT)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                ipk = [f for f in os.listdir(out) if f.endswith(".ipk")]
                self.assertEqual(len(ipk), 1)
                with tarfile.open(os.path.join(out, ipk[0]), "r:gz") as outer:
                    control_gz, data_gz = _member(outer, "control.tar.gz"), _member(outer, "data.tar.gz")
                with tarfile.open(fileobj=io.BytesIO(control_gz), mode="r:gz") as ctl:
                    control = _member(ctl, "control").decode("utf-8")
                m = re.search(r"^Installed-Size: (\d+)$", control, re.M)
                self.assertIsNotNone(m, control)
                self.assertEqual(int(m.group(1)), len(gzip.decompress(data_gz)))
                self.assertGreater(int(m.group(1)), 10240, "bytes, not KiB")


if __name__ == "__main__":
    unittest.main()
