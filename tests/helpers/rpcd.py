"""rpcd handler backend plumbing (moved from tests/_impl.py in PR-G4).

test_luci_app_homenet.py's contract is implementation-agnostic. The backend is
chosen by HOMENET_RPCD_IMPL (default "go" since PR-G4; "sh" stays selectable
only while the sh handler still exists) and this module builds the argv and
skip decision for the handler invocation.
"""

from __future__ import annotations

import os
import shlex
import shutil

from helpers import homenet_bin

JSHN_SH = "/usr/share/libubox/jshn.sh"


def impl() -> str:
    return os.environ.get("HOMENET_RPCD_IMPL", "go")


def go_binary() -> str:
    return homenet_bin.go_binary()


def skip_reason() -> str | None:
    # The sh handler requires libubox jshn; the go binary is self-contained.
    if impl() == "sh" and not os.path.exists(JSHN_SH):
        return "jshn.sh (libubox jshn) is not available; OpenWrt rootfs CI covers handler execution"
    return None


def handler_argv(handler_path: str, *args: str) -> list[str]:
    if impl() == "go":
        return [go_binary(), "__rpcd", *args]
    sh = shutil.which("sh")
    if sh is None:
        raise RuntimeError("POSIX sh is not available")
    return [sh, handler_path, *args]


def fake_uci_script(values: dict) -> str:
    """Fake `uci` shim.

    Keeps the original `-q get openclash.config.<key>` branch and adds
    `-q show openclash.config` (single-fork whole-config read used by the go
    backend). Invocations are appended to $FAKE_INVOKE_LOG when set (for the
    fork-count regression gate)."""
    lines = [
        "#!/bin/sh",
        '[ -n "${FAKE_INVOKE_LOG-}" ] && echo uci >> "$FAKE_INVOKE_LOG"',
        'case "${2-}" in',
        "  get)",
        '    case "${3-}" in',
    ]
    for key in ("config_path", "enable", "smart_enable", "core_type", "operation_mode", "mixed_port"):
        val = values.get(key)
        if val is None:
            lines.append(f"      openclash.config.{key}) exit 1 ;;")
        else:
            lines.append(f"      openclash.config.{key}) printf '%s\\n' {shlex.quote(val)} ;;")
    lines += [
        "      *) exit 1 ;;",
        "    esac",
        "    ;;",
        "  show)",
        '    [ "${3-}" = "openclash.config" ] || exit 1',
    ]
    for key in ("config_path", "enable", "smart_enable", "core_type", "operation_mode", "mixed_port"):
        val = values.get(key)
        if val is not None:
            lines.append(f"    printf \"openclash.config.{key}='%s'\\n\" {shlex.quote(val)}")
    lines += [
        "    ;;",
        "  *) exit 1 ;;",
        "esac",
    ]
    return "\n".join(lines) + "\n"
