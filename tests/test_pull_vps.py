#!/usr/bin/env python3
"""Unit tests for singbox client-params.json export and homenet pull-vps automation."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest

from helpers import homenet_bin  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOMENET = homenet_bin.go_binary()


OLD_UUID = "-".join(["11111111", "1111", "4111", "8111", "111111111111"])
NEW_UUID = "-".join(["22222222", "2222", "4222", "8222", "222222222222"])
OLD_PUB = "A" * 43
NEW_PUB = "B" * 43


SAMPLE_SECRETS = f"""# Top comment preserved
controller_secret: "StrongCtrlSecret1234567890"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"

# Subscriptions comment preserved
subscriptions:
  primary: "https://primary.example.invalid/sub"
  backups:
    - name: "prpr"
      url: "https://prpr.example.invalid/sub"

# VPS nodes comment preserved
vps_nodes:
  - name: "LAX"
    region: "US"
    server: "198.51.100.1"
    port: "443"
    uuid: "{OLD_UUID}"
    sni: "www.microsoft.com"
    public_key: "{OLD_PUB}"
    short_id: "01020304"
    relay_group: "🚀 机场跳板"
  - name: "TYO"
    region: "AP"
    server: "198.51.100.2"
    port: "8443"
    uuid: "{OLD_UUID}"
    sni: "www.apple.com"
    public_key: "{OLD_PUB}"
    short_id: "05060708"
    relay_group: "🚀 机场跳板"

personal_domains:
  - "ddns.example.invalid"
"""


class TestPullVpsEngineAndCli(unittest.TestCase):
    def test_homenet_pull_vps_missing_default_key_and_mock_dropbear_pull(self):
        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = os.path.join(tmp, "sec_providers")
            os.makedirs(sec_dir, mode=0o700)
            sec = os.path.join(sec_dir, "secrets.yaml")
            with open(sec, "w", encoding="utf-8", newline="\n") as f:
                f.write(SAMPLE_SECRETS)
            os.chmod(sec, 0o600)

            env = os.environ.copy()
            env["OPENCLASH_DIR"] = tmp
            env["BACKUP_DIR"] = os.path.join(tmp, "backups")

            # 1) Missing default vps_pull.key -> clear dropbearkey hint and exit != 0
            p_nokey = subprocess.run(
                [HOMENET, "pull-vps", "root@203.0.113.88", "--node", "LAX"],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(p_nokey.returncode, 0)
            self.assertIn("dropbearkey", p_nokey.stderr)
            self.assertIn("vps_pull.key", p_nokey.stderr)

            # 2) Create default key + mock Dropbear ssh -> updates secrets.yaml cleanly
            key_p = os.path.join(sec_dir, "vps_pull.key")
            with open(key_p, "w", encoding="utf-8") as f:
                f.write("mock-key\n")
            os.chmod(key_p, 0o600)

            mock_bin = os.path.join(tmp, "bin")
            os.makedirs(mock_bin)
            mock_ssh = os.path.join(mock_bin, "dbclient")
            ssh_args_log = os.path.join(tmp, "ssh_args.log")
            with open(mock_ssh, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    f'printf "%s\\n" "$*" > "{ssh_args_log}"\n'
                    'cat <<EOF\n'
                    '{\n'
                    '  "server": "203.0.113.88",\n'
                    '  "port": 443,\n'
                    f'  "uuid": "{NEW_UUID}",\n'
                    f'  "public_key": "{NEW_PUB}",\n'
                    '  "short_id": "aabbccdd",\n'
                    '  "sni": "www.amd.com"\n'
                    '}\n'
                    'EOF\n'
                )
            os.chmod(mock_ssh, 0o755)

            env["SSH_BIN"] = mock_ssh
            p_ok = subprocess.run(
                [HOMENET, "pull-vps", "root@203.0.113.88", "--node", "LAX", "-p", "2222"],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            self.assertNotIn(NEW_UUID, p_ok.stdout)
            self.assertNotIn(NEW_PUB, p_ok.stdout)

            # Verify Dropbear -y -i <key> -p 2222 syntax was used
            with open(ssh_args_log, "r", encoding="utf-8") as f:
                args_txt = f.read()
            self.assertIn("-y -i", args_txt)
            self.assertIn("-p 2222", args_txt)
            self.assertIn("cat /etc/sing-box/client-params.json", args_txt)

            # Verify secrets.yaml updated atomically with 600 perm
            self.assertEqual(stat.S_IMODE(os.stat(sec).st_mode), 0o600)
            with open(sec, "r", encoding="utf-8") as f:
                updated = f.read()
            self.assertIn('short_id: "aabbccdd"', updated)
            self.assertIn('sni: "www.amd.com"', updated)

if __name__ == "__main__":
    unittest.main()
