#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare an optional, unpacked copy of a trusted Mihomo ELF on a build host.

No downloads, execution of the input, installation or change to the router.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(128 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def elf_identity(path):
    with path.open("rb") as f:
        header = f.read(20)
    if len(header) != 20 or header[:4] != b"\x7fELF" or header[4] not in (1, 2) or header[5] not in (1, 2):
        raise ValueError("expected a Linux ELF executable")
    # ELF class, endianness and machine must survive unpacking.
    return header[4:6], header[18:20]


def prepare(source, destination, expected, *, report=False):
    if source.is_symlink() or not source.is_file():
        raise ValueError("input must be a regular file")
    if destination.exists() or destination.is_symlink():
        raise ValueError("refusing to replace an existing file")
    with tempfile.TemporaryDirectory(dir=destination.parent) as d:
        # Work from an immutable snapshot with fixed names. No system config
        # or subscription files are needed.
        packed, plain = Path(d) / "packed", Path(d) / "plain"
        shutil.copyfile(source, packed)
        if digest(packed) != expected.lower():
            raise ValueError("input SHA-256 mismatch")
        identity = elf_identity(packed)
        for args in (["-t", "packed"], ["-d", "-o", "plain", "packed"]):
            subprocess.run(["upx", *args], cwd=d, check=True, timeout=90,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not plain.is_file() or plain.is_symlink() or elf_identity(plain) != identity:
            raise ValueError("unpacked architecture mismatch")
        if plain.stat().st_size <= packed.stat().st_size:
            raise ValueError("not a smaller packed input")
        checksum = digest(plain)
        plain.chmod(0o700)
        # Atomic no-replace publication on the same filesystem.
        packed_size = packed.stat().st_size
        plain_size = plain.stat().st_size
        os.link(plain, destination)
    if report:
        return {
            "sha256": checksum,
            "packed_bytes": packed_size,
            "unpacked_bytes": plain_size,
            "extra_bytes": plain_size - packed_size,
            "both_bytes": packed_size + plain_size,
        }
    return checksum


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("--sha256", required=True, help="expected SHA-256 of the trusted packed binary")
    p.add_argument("--report", action="store_true",
                   help="include file sizes and space for both copies as JSON")
    args = p.parse_args()
    try:
        result = prepare(args.source, args.destination, args.sha256, report=args.report)
        print(json.dumps(result, sort_keys=True) if args.report else result)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        p.error(str(exc))


if __name__ == "__main__":
    main()
