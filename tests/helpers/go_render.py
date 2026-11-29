"""Go-side render source for the live mihomo tests (PR-G4 C5, ruling C4-f 4).

The Python engine is gone; live tests that need a rendered/exported config
run the native binary in a private OPENCLASH_DIR: a real `homenet sync`
(the staging generation holds the merged rules, landing file and rendered
config) and `homenet export` (single-file portable config). CORE_BIN points
at a missing path so sync skips the router core precheck.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess

from helpers import homenet_bin


def _env(oc_dir: str, secrets: str, template: str) -> dict:
    env = dict(os.environ)
    env.update({
        "OPENCLASH_DIR": oc_dir,
        "SECRETS_FILE": secrets,
        "MAIN_TPL": template,
        "BACKUP_DIR": os.path.join(oc_dir, "backups"),
        "CORE_BIN": os.path.join(oc_dir, "no-core"),
    })
    return env


def _run(args: list[str], env: dict) -> None:
    p = subprocess.run([homenet_bin.go_binary(), *args], env=env, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"homenet {args[0]} failed (rc={p.returncode}): {p.stderr[-2000:]}")


def sync_generation(oc_dir: str, secrets: str, template: str) -> dict:
    """Run `homenet sync`; return the published generation's file paths
    (cfg, landing, high_risk) inside the staging directory."""
    env = _env(oc_dir, secrets, template)
    _run(["sync"], env)
    staging = os.path.join(os.path.dirname(secrets), ".staging")
    with open(os.path.join(staging, "active-generation.json"), encoding="utf-8") as fh:
        gen_id = json.load(fh)["generation_id"]
    gen_dir = os.path.join(staging, "generations", gen_id)
    return {
        "cfg": os.path.join(gen_dir, "OpenClash-v3.1.2-Final.yaml"),
        "landing": os.path.join(gen_dir, "landing_nodes.yaml"),
        "high_risk": os.path.join(gen_dir, "high_risk_custom.yaml"),
        "env": env,
    }


def render_into(oc_dir: str, secrets: str, template: str, rules_out: str, landing_out: str, cfg_out: str) -> None:
    """Equivalent of engine.cmd_merge_rules + engine.cmd_render: sync a
    generation, then copy the merged rules / landing / rendered config to the
    requested paths (0600)."""
    gen = sync_generation(oc_dir, secrets, template)
    for src, dst in ((gen["high_risk"], rules_out), (gen["landing"], landing_out), (gen["cfg"], cfg_out)):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o600)


def export_full(oc_dir: str, secrets: str, template: str, out: str) -> None:
    """`homenet export <out>` after a sync (the verified generation's rules are embedded)."""
    env = _env(oc_dir, secrets, template)
    _run(["export", out], env)
