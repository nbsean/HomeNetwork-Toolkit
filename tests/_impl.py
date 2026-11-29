"""Compatibility forwarder (PR-G4): the rpcd backend plumbing lives in
tests/helpers/rpcd.py. Kept because existing tests and the OpenWrt rootfs
workflow import `_impl`. HOMENET_RPCD_IMPL now defaults to "go".
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from helpers.rpcd import (  # noqa: E402,F401
    JSHN_SH,
    fake_uci_script,
    go_binary,
    handler_argv,
    impl,
    skip_reason,
)

