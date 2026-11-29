"""Locate the native Go `homenet` binary for black-box (T-A) tests.

PR-G4 drops the bash `homenet` and its HOMENET_IMPL seam: T-A tests invoke the
Go binary directly. HOMENET_SHARE_DIR defaults to the repository root, which is
what the old seam did with
`export HOMENET_SHARE_DIR="${HOMENET_SHARE_DIR:-$SCRIPT_DIR}"`, so templates and
the exec-legacy scripts resolve from the checkout.
"""

from __future__ import annotations

import os

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("HOMENET_SHARE_DIR", REPO_ROOT)

_PLACEHOLDER = os.path.join(REPO_ROOT, "homenet-go-binary-not-configured")


def go_binary() -> str:
    """Path from HOMENET_GO_BINARY, else HOMENET_GO_BIN.

    In CI (the CI environment variable is set) a missing or non-executable
    binary is a hard failure, never a skip. Locally a placeholder path is
    returned so that any test that executes it fails loudly."""
    path = os.environ.get("HOMENET_GO_BINARY") or os.environ.get("HOMENET_GO_BIN") or ""
    usable = bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)
    if os.environ.get("CI") and not usable:
        raise RuntimeError("CI: HOMENET_GO_BINARY/HOMENET_GO_BIN must point to an executable Go homenet binary")
    return path or _PLACEHOLDER


def available() -> bool:
    path = go_binary()
    return os.path.isfile(path) and os.access(path, os.X_OK)
