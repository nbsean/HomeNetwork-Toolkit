"""Engine shim for T-A call sites that used the Python engine module (PR-G4).

Pure helpers mirror internal/policy/posixpath.go (manifestMemberName :19,
isExcludedRuntimePath :97). cmd_create_snapshot / cmd_check_space run the
retained internal `homenet __engine create-snapshot|check-space` subcommands.
Child stdout/stderr are re-emitted through sys.stdout / sys.stderr so callers
that use contextlib.redirect_stdout see the same text as with the in-process
Python functions.
"""

from __future__ import annotations

import posixpath
import re
import subprocess
import sys

from helpers import homenet_bin

MANIFEST_MEMBER_NAME = ".homenet-manifest.json"

_RESTORE_STAGE_PREFIX = ".restore-staging."
_PARTIAL_RUNTIME_RE = re.compile(r"\.(tmp|restore|prerestore|txnext|txbak)\.[0-9A-Za-z._-]+$")


def _is_excluded_runtime_path(norm_rel: str) -> bool:
    norm = posixpath.normpath(norm_rel)
    parts = norm.split("/")
    base = parts[-1] if parts else ""
    if base == "cache.db" or ".staging" in parts:
        return True
    if base.startswith(_RESTORE_STAGE_PREFIX):
        return True
    return _PARTIAL_RUNTIME_RE.search(base) is not None


def _run_engine(*args: str) -> int:
    proc = subprocess.run(
        [homenet_bin.go_binary(), "__engine", *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return proc.returncode


def cmd_create_snapshot(
    backup_dir: str,
    snap_root: str,
    openclash_dir: str,
    min_free_mib: int,
    target_cfg: str,
    landing_file: str,
    high_risk_file: str,
    rule_symlink: str,
    secrets_file: str,
    restore_root: str = "/",
) -> int:
    return _run_engine(
        "create-snapshot",
        backup_dir,
        snap_root,
        openclash_dir,
        str(int(min_free_mib)),
        target_cfg,
        landing_file,
        high_risk_file,
        rule_symlink,
        secrets_file,
        restore_root,
    )


def cmd_check_space(target_dir: str, min_free_mib: int, source_paths: list[str]) -> int:
    return _run_engine("check-space", target_dir, str(int(min_free_mib)), *source_paths)
