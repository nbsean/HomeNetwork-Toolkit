#!/usr/bin/env python3
"""Stage 3 (9 core features) unit tests with synthetic credentials only."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

from helpers import homenet_bin  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOMENET = homenet_bin.go_binary()
MAIN_TPL = os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml")
TLS_MGR = os.path.join(REPO_ROOT, "security", "tls-cert-manager.sh")
SEC_AUDIT = os.path.join(REPO_ROOT, "security", "security-audit.sh")
BACKUP_MGR = os.path.join(REPO_ROOT, "backup", "backup-manager.sh")
NET_DIAG = os.path.join(REPO_ROOT, "network", "net-diag.sh")

SYNTH_UUID_A = "-".join(["aaaaaaaa", "1111", "4222", "8333", "bbbbbbbbbbbb"])
SYNTH_UUID_B = "-".join(["cccccccc", "2222", "4333", "8444", "dddddddddddd"])
SYNTH_PUBKEY = "E" * 43


class TestStage3Features(unittest.TestCase):
    def test_tls_cert_manager_dry_run_and_status(self):
        p_dry = subprocess.run(["bash", TLS_MGR, "issue", "example.invalid", "--dry-run"], capture_output=True, text=True)
        self.assertEqual(p_dry.returncode, 0, p_dry.stderr)
        self.assertIn("dry-run", p_dry.stdout)

        # Generate a temporary self-signed cert to verify status expiry parsing
        with tempfile.TemporaryDirectory() as tmp:
            cdir = os.path.join(tmp, "example.invalid")
            os.makedirs(cdir, mode=0o700)
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "60",
                    "-subj", "/CN=example.invalid",
                    "-keyout", os.path.join(cdir, "privkey.pem"),
                    "-out", os.path.join(cdir, "fullchain.pem"),
                ],
                check=True, capture_output=True,
            )
            os.chmod(os.path.join(cdir, "privkey.pem"), 0o600)
            env = os.environ.copy()
            env["CERT_BASE_DIR"] = tmp
            p_st = subprocess.run(["bash", TLS_MGR, "status", "example.invalid"], env=env, capture_output=True, text=True)
            self.assertEqual(p_st.returncode, 0, p_st.stderr)
            self.assertIn("剩余天数", p_st.stdout)

    def test_us_ap_naming_relay_adaptation_and_full_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            sec = os.path.join(tmp, "secrets.yaml")
            out_full = os.path.join(tmp, "exported.yaml")
            with open(sec, "w", encoding="utf-8") as f:
                f.write(f"""
controller_secret: "SyntheticStrongSecret987654"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"
subscriptions:
  primary: "https://example.invalid/sub"
vps_nodes:
  - name: "LAX"
    region: "US"
    server: "us.example.invalid"
    port: "443"
    uuid: "{SYNTH_UUID_A}"
    sni: "sni.example.invalid"
    public_key: "{SYNTH_PUBKEY}"
    short_id: "01234567"
  - name: "TYO"
    region: "AP"
    server: "ap.example.invalid"
    port: "8443"
    uuid: "{SYNTH_UUID_B}"
    sni: "sni.example.invalid"
    public_key: "{SYNTH_PUBKEY}"
    short_id: "89abcdef"
    relay_group: "🇭🇰 香港节点"
personal_domains:
  - "ddns.example.invalid"
""")
            os.chmod(sec, 0o600)
            # PR-G4 C5 (ruling C4-f 3b): Go CLI `homenet export <out>` replaces
            # `python3 secrets-engine.py export-full` (no rules file either way).
            env = dict(os.environ, SECRETS_FILE=sec, MAIN_TPL=MAIN_TPL, OPENCLASH_DIR=os.path.join(tmp, "oc"),
                       HIGH_RISK_FILE=os.path.join(tmp, "absent-high-risk.yaml"))
            p = subprocess.run(
                [HOMENET, "export", out_full],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(out_full, "r", encoding="utf-8") as f:
                exported = f.read()
            self.assertIn("US-Self-Direct-LAX", exported)
            self.assertIn("US-Self-Relay-LAX", exported)
            self.assertIn("AP-Self-Direct-TYO", exported)
            self.assertIn("AP-Self-Relay-TYO", exported)
            self.assertIn('dialer-proxy: "🚀 机场跳板"', exported)
            self.assertIn('dialer-proxy: "🇭🇰 香港节点"', exported)
            self.assertIn("support-x25519mlkem768: true", exported)
            self.assertNotIn("<INPUT_", exported)

    def test_backup_prune_security_audit_and_net_diag(self):
        with tempfile.TemporaryDirectory() as tmp:
            bdir = os.path.join(tmp, "baks")
            os.makedirs(bdir, mode=0o700)
            for i in range(4):
                p = os.path.join(bdir, f"openclash-backup-2026010{i}-000000.tar.gz")
                with open(p, "wb") as f:
                    f.write(b"dummy")
                with open(p + ".sha256", "w", encoding="utf-8") as f:
                    f.write("0" * 64 + "\n")
                os.utime(p, (1700000000 + i * 10, 1700000000 + i * 10))
            env = os.environ.copy()
            env["BACKUP_DIR"] = bdir
            pr = subprocess.run(["bash", BACKUP_MGR, "prune", "--keep", "2"], env=env, capture_output=True, text=True)
            self.assertEqual(pr.returncode, 0, pr.stderr)
            remaining = [x for x in os.listdir(bdir) if x.endswith(".tar.gz")]
            self.assertEqual(len(remaining), 2)

        pa = subprocess.run(["bash", SEC_AUDIT], capture_output=True, text=True)
        self.assertEqual(pa.returncode, 0, pa.stderr)

        pd = subprocess.run(["bash", NET_DIAG, "--offline"], capture_output=True, text=True)
        self.assertEqual(pd.returncode, 0, pd.stderr)


if __name__ == "__main__":
    unittest.main()
