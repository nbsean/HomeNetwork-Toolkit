# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic route lookup for the offline VPS export fixtures."""

from __future__ import annotations

import os
from pathlib import Path


def route_path(root: str) -> str:
    tools = Path(root, "route-tools")
    tools.mkdir()
    ip = tools / "ip"
    ip.write_text(
        '#!/bin/sh\n'
        '[ "$*" = "-4 route get 192.0.2.1" ] || exit 1\n'
        'echo "192.0.2.1 dev eth0 src 192.0.2.29"\n',
        encoding="ascii",
    )
    ip.chmod(0o700)
    return str(tools) + os.pathsep + os.environ.get("PATH", "")
