#!/usr/bin/env python3
"""Unit tests for AnyTLS landing node rendering, security, pull-vps guard, and Mihomo -t validation."""

from __future__ import annotations

import gzip
import os
import platform
import shutil
import subprocess
import tempfile
import unittest
import urllib.request


import sys  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import go_render  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN_TPL = os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml")


SYNTH_UUID = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])
SYNTH_PUBKEY = "A" * 43
MIHOMO_ANYTLS_VERSION = "v1.19.34"
MIHOMO_ANYTLS_URL = (
    f"https://github.com/MetaCubeX/mihomo/releases/download/"
    f"{MIHOMO_ANYTLS_VERSION}/mihomo-linux-amd64-{MIHOMO_ANYTLS_VERSION}.gz"
)


def _base_secrets_header(secret: str = "SynthCtrlSecret1234567890") -> str:
    return (
        f'controller_secret: "{secret}"\n'
        'controller_bind: "127.0.0.1:9090"\n'
        'proxy_bind: "127.0.0.1"\n'
        "subscriptions:\n"
        '  primary: "https://primary.example.invalid/sub"\n'
    )


def _write_secrets(tmp: str, content: str, name: str = "secrets.yaml") -> str:
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8", newline="\n") as fp:
        fp.write(content)
    os.chmod(path, 0o600)
    return path


class TestAnyTlsSupport(unittest.TestCase):
    def test_mihomo_t_validates_rendered_and_exported_anytls_configs(self):
        mihomo_env = os.environ.get("MIHOMO_BIN", "").strip()
        in_ci = os.environ.get("GITHUB_ACTIONS") == "true" and platform.system() == "Linux"
        if not mihomo_env and not in_ci:
            self.skipTest("Requires MIHOMO_BIN or Linux GitHub Actions runner for Mihomo v1.19.34 -t check")

        synth_pw = "CiMihomoAnyTls_Special#2026!"
        secrets_body = _base_secrets_header("CiAnyTlsCtrlSecret123456") + f"""vps_nodes:
  - name: "LAX"
    region: "US"
    type: vless
    server: "us.example.invalid"
    port: "443"
    uuid: "{SYNTH_UUID}"
    sni: "www.microsoft.com"
    public_key: "{SYNTH_PUBKEY}"
    short_id: "01234567"
  - name: "SG-AT"
    region: "AP"
    server: "sg-at.example.invalid"
    port: "8443"
    password: "{synth_pw}"
    sni: "www.apple.com"
    client_fingerprint: "chrome"
    skip_cert_verify: false
    idle_session_check_interval: 30
    idle_session_timeout: 60
    min_idle_session: 0
    type: anytls
personal_domains:
  - "ddns.example.invalid"
high_risk_domains:
  - "DOMAIN-SUFFIX,risk.example.invalid"
"""

        with tempfile.TemporaryDirectory() as work:
            if mihomo_env:
                mihomo_bin = mihomo_env
            else:
                mihomo_bin = os.path.join(work, "mihomo")
                gz_path = os.path.join(work, "mihomo.gz")
                urllib.request.urlretrieve(MIHOMO_ANYTLS_URL, gz_path)
                with gzip.open(gz_path, "rb") as src, open(mihomo_bin, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(mihomo_bin, 0o755)

            sec_dir = os.path.join(work, "sec_providers")
            cfg_dir = os.path.join(work, "config")
            rule_dir = os.path.join(work, "rule_provider")
            for d in (sec_dir, cfg_dir, rule_dir):
                os.makedirs(d, exist_ok=True)
            os.chmod(sec_dir, 0o700)

            sec = _write_secrets(sec_dir, secrets_body)
            rules_out = os.path.join(sec_dir, "high_risk_custom.yaml")
            rules_link = os.path.join(rule_dir, "high_risk_custom.yaml")
            land = os.path.join(sec_dir, "landing_nodes.yaml")
            rendered_cfg = os.path.join(cfg_dir, "rendered.yaml")
            exported_cfg = os.path.join(cfg_dir, "exported.yaml")
            airport_file = os.path.join(sec_dir, "airport_primary.yaml")
            with open(airport_file, "w", encoding="utf-8", newline="\n") as fp:
                fp.write(
                    "proxies:\n"
                    '  - { name: "HK-Dummy", type: socks5, server: 127.0.0.1, port: 1081 }\n'
                    '  - { name: "SG-Dummy", type: socks5, server: 127.0.0.1, port: 1082 }\n'
                    '  - { name: "US-Dummy", type: socks5, server: 127.0.0.1, port: 1083 }\n'
                    '  - { name: "JP-Dummy", type: socks5, server: 127.0.0.1, port: 1084 }\n'
                )
            os.chmod(airport_file, 0o600)

            # PR-G4 C5 (ruling C4-f 4): Go render source - real `homenet sync`
            # in this private OPENCLASH_DIR, then `homenet export`.
            go_render.render_into(work, sec, MAIN_TPL, rules_out, land, rendered_cfg)
            os.symlink(rules_out, rules_link)
            go_render.export_full(work, sec, MAIN_TPL, exported_cfg)

            p_render = subprocess.run(
                [mihomo_bin, "-d", work, "-t", "-f", rendered_cfg],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_render.returncode, 0, p_render.stdout + p_render.stderr)
            self.assertNotIn(synth_pw, p_render.stdout + p_render.stderr)

            empty_work = os.path.join(work, "empty_export")
            os.makedirs(os.path.join(empty_work, "sec_providers"), exist_ok=True)
            standalone = os.path.join(empty_work, "standalone.yaml")
            shutil.copy2(exported_cfg, standalone)
            shutil.copy2(airport_file, os.path.join(empty_work, "sec_providers", "airport_primary.yaml"))

            p_export = subprocess.run(
                [mihomo_bin, "-d", empty_work, "-t", "-f", standalone],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_export.returncode, 0, p_export.stdout + p_export.stderr)
            self.assertNotIn(synth_pw, p_export.stdout + p_export.stderr)

if __name__ == "__main__":
    unittest.main()
