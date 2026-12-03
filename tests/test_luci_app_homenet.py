#!/usr/bin/env python3
"""P1 synthetic tests for luci-app-homenet.

Validates the locked contract: menu/ACL JSON, read-only rpcd handler output,
stdin-based rpc invocation, unified redaction + JSON encoding on normal and
error paths, whitelisted UCI field output, exact sensitive-group isolation,
snapshot enumeration without reading archive bodies, loaded-state gating on
runtime evidence, OOM exit-status handling, pure-LF sources, ShellCheck, the
standalone IPK payload/mode parity and the SDK Build/Prepare + Build/Compile
presence.
"""

from __future__ import annotations

import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _impl

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(REPO_ROOT, "luci-app-homenet")
MAKEFILE = os.path.join(APP_DIR, "Makefile")
BUILD_SCRIPT = os.path.join(APP_DIR, "build-ipk.sh")
HANDLER = os.path.join(APP_DIR, "root", "usr", "libexec", "rpcd", "homenet")
ACL_JSON = os.path.join(APP_DIR, "root", "usr", "share", "rpcd", "acl.d", "luci-app-homenet.json")
MENU_JSON = os.path.join(APP_DIR, "root", "usr", "share", "luci", "menu.d", "luci-app-homenet.json")
OVERVIEW_JS = os.path.join(APP_DIR, "htdocs", "luci-static", "resources", "view", "homenet", "overview.js")
AUDIT_JS = os.path.join(APP_DIR, "htdocs", "luci-static", "resources", "view", "homenet", "audit.js")
CONTROLLER_LUA = os.path.join(APP_DIR, "root", "usr", "lib", "lua", "luci", "controller", "homenet.lua")
OVERVIEW_HTM = os.path.join(APP_DIR, "root", "usr", "lib", "lua", "luci", "view", "homenet", "overview.htm")
AUDIT_HTM = os.path.join(APP_DIR, "root", "usr", "lib", "lua", "luci", "view", "homenet", "audit.htm")
README = os.path.join(APP_DIR, "README.md")
TEMPLATE = os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml")

ALL_SOURCES = [
    MAKEFILE,
    BUILD_SCRIPT,
    ACL_JSON,
    MENU_JSON,
    OVERVIEW_JS,
    AUDIT_JS,
    CONTROLLER_LUA,
    OVERVIEW_HTM,
    AUDIT_HTM,
    README,
    os.path.abspath(__file__),
]

EXPECTED_INSTALL = [
    ("usr/share/rpcd/acl.d/luci-app-homenet.json", "0644"),
    ("usr/share/luci/menu.d/luci-app-homenet.json", "0644"),
    ("www/luci-static/resources/view/homenet/overview.js", "0644"),
    ("www/luci-static/resources/view/homenet/audit.js", "0644"),
    ("usr/lib/lua/luci/controller/homenet.lua", "0644"),
    ("usr/lib/lua/luci/view/homenet/overview.htm", "0644"),
    ("usr/lib/lua/luci/view/homenet/audit.htm", "0644"),
    ("www/luci-static/resources/view/homenet/console.js", "0644"),
    ("www/luci-static/resources/homenet/hn-core.js", "0644"),
    ("www/luci-static/resources/homenet/hn-qr.js", "0644"),
    ("www/luci-static/resources/homenet/hn-common.js", "0644"),
    ("www/luci-static/resources/homenet/hn-app.js", "0644"),
    ("www/luci-static/resources/homenet/hn.css", "0644"),
    ("usr/lib/lua/luci/view/homenet/console.htm", "0644"),
    ("www/luci-static/resources/homenet/hn-orchestrate.js", "0644"),  # T-C UI-2
    ("www/luci-static/resources/homenet/hn-inbound.js", "0644"),  # T-C UI-2
    ("www/luci-static/resources/homenet/hn-nezha.js", "0644"),  # T-C UI-2
]

# T-C (go engine): the rpcd handler entry is now a symlink to the Go backend.
RPCD_ENTRY = "usr/libexec/rpcd/homenet"
RPCD_ENTRY_TARGET = "/usr/bin/homenet"

SH = shutil.which("sh")
SHELLCHECK = shutil.which("shellcheck")
JSHN_SH = "/usr/share/libubox/jshn.sh"

SHIELD = "\U0001F6E1\uFE0F"
DIRECT_POOL = SHIELD + " 自建直连"
RELAY_POOL = SHIELD + " 自建中转"
PAYPAL_GROUP = "\U0001F4B3 跨区支付（PayPal）"
RISK_GROUP = "\U0001F512 高风险定制"
AI_GROUP = "\U0001F916 AI 服务"

CONFIG_FILENAME = "OpenClash-v3.1.2-Final.yaml"


def _pools_block() -> str:
    return (
        "proxy-groups:\n"
        f'  - name: "{DIRECT_POOL}"\n'
        "    type: fallback\n"
        "    use:\n"
        "      - landing_nodes\n"
        '    filter: "^([A-Z]{2}-)?Self-Direct-"\n'
        "    proxies:\n"
        "      - REJECT\n"
        f'  - name: "{RELAY_POOL}"\n'
        "    type: fallback\n"
        "    use:\n"
        "      - landing_nodes\n"
        '    filter: "^([A-Z]{2}-)?Self-Relay-"\n'
        "    proxies:\n"
        "      - REJECT\n"
    )


def _sensitive_ok_block() -> str:
    return (
        f'  - name: "{PAYPAL_GROUP}"\n'
        "    type: select\n"
        "    proxies:\n"
        f'      - "{DIRECT_POOL}"\n'
        f'      - "{RELAY_POOL}"\n'
        "      - REJECT\n"
        f'  - name: "{RISK_GROUP}"\n'
        "    type: select\n"
        "    proxies:\n"
        f'      - "{RELAY_POOL}"\n'
        f'      - "{DIRECT_POOL}"\n'
        "      - REJECT\n"
        f'  - name: "{AI_GROUP}"\n'
        "    type: select\n"
        "    proxies:\n"
        f'      - "{DIRECT_POOL}"\n'
        f'      - "{RELAY_POOL}"\n'
        "      - REJECT\n"
    )


_RULE_PROVIDERS_BLOCK = (
    "rule-providers:\n"
    "  github_domain:\n"
    "    type: http\n"
    "    behavior: domain\n"
    "    format: mrs\n"
    "    path: ./rule_provider/github_domain.mrs\n"
    "  ads_domain:\n"
    "    type: http\n"
    "    behavior: domain\n"
    "    format: mrs\n"
    "    path: ./rule_provider/ads_domain.mrs\n"
    "rules:\n"
    "  - MATCH,DIRECT\n"
)


def _build_config(sensitive_block: str, with_rule_providers: bool = True) -> str:
    tail = _RULE_PROVIDERS_BLOCK if with_rule_providers else "rules:\n  - MATCH,DIRECT\n"
    return _pools_block() + sensitive_block + tail


LOADED_CONFIG_SAMPLE = _build_config(_sensitive_ok_block())


def _write(path: str, text: str, mode: int | None = None) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    if mode is not None:
        os.chmod(path, mode)


def _write_bin(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _fake_uci(openclash: str, values: dict) -> str:
    defaults = {
        "config_path": os.path.join(openclash, "config", CONFIG_FILENAME),
        "enable": "1",
        "smart_enable": "1",
        "core_type": "Smart",
        "operation_mode": "fake-ip",
        "mixed_port": "7893",
    }
    defaults.update(values)
    return _impl.fake_uci_script(defaults)


def _fake_dmesg(ok: bool = True, has_oom: bool = True) -> str:
    body = '[ -n "${FAKE_INVOKE_LOG-}" ] && echo dmesg >> "$FAKE_INVOKE_LOG"\n'
    if has_oom:
        body += (
            'echo "kernel: oom-kill:constraint=CONSTRAINT_NONE"\n'
            'echo "kernel: Out of memory: Killed process 123 (test)"\n'
        )
    else:
        body += 'echo "kernel: benign message"\n'
    body += "exit 0\n" if ok else "exit 1\n"
    return "#!/bin/sh\n" + body


class TestLuciAppHomenet(unittest.TestCase):
    maxDiff = None

    # ------------------------------------------------------------------ helpers
    def _tree(self, base: str) -> tuple[str, str]:
        openclash = os.path.join(base, "etc", "openclash")
        providers = os.path.join(openclash, "sec_providers")
        os.makedirs(providers, exist_ok=True)
        os.chmod(providers, 0o700)
        synthetic_uuid = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])
        sensitive_seed = "\n".join(
            [
                'controller_secret: "INJECTED_SECRET_VALUE"',
                f'uuid: "{synthetic_uuid}"',
                'subscription: "' + "https" + "://sub.example.invalid/path?token=INJECTED_TOKEN" + '"',
                'node_uri: "' + "anytls" + "://user:INJECTED_PASSWORD@example.invalid:8443" + '"',
                "",
            ]
        )
        _write(os.path.join(providers, "secrets.yaml"), sensitive_seed, 0o600)
        cfg_dir = os.path.join(openclash, "config")
        os.makedirs(cfg_dir, exist_ok=True)
        _write(os.path.join(cfg_dir, CONFIG_FILENAME), LOADED_CONFIG_SAMPLE)
        # Stale known-path file: must never be treated as "loaded" on its own.
        _write(os.path.join(openclash, CONFIG_FILENAME), "rules: []\n")
        rule_dir = os.path.join(openclash, "rule_provider")
        os.makedirs(rule_dir, exist_ok=True)
        _write(os.path.join(rule_dir, "github_domain.mrs"), "x")
        _write(os.path.join(rule_dir, "ads_domain.mrs"), "x")
        _write(os.path.join(base, "meminfo.txt"), "MemTotal:       1000 kB\nMemAvailable:    400 kB\n")
        backups = os.path.join(base, "backups")
        os.makedirs(backups, exist_ok=True)
        os.chmod(backups, 0o700)
        return openclash, backups

    def _env(self, base: str, openclash: str, backups: str, uci_values: dict | None = None,
             dmesg_ok: bool = True, dmesg_oom: bool = True) -> dict[str, str]:
        fake_bin = os.path.join(base, "fakebin")
        os.makedirs(fake_bin, exist_ok=True)
        _write(os.path.join(fake_bin, "uci"), _fake_uci(openclash, uci_values or {}), 0o755)
        _write(os.path.join(fake_bin, "dmesg"), _fake_dmesg(dmesg_ok, dmesg_oom), 0o755)
        env = os.environ.copy()
        env["PATH"] = fake_bin + os.pathsep + env.get("PATH", "")
        env["HOMENET_OPENCLASH_DIR"] = openclash
        env["HOMENET_BACKUP_DIR"] = backups
        env["HOMENET_TX_STATE"] = os.path.join(backups, "tx-state.json")
        env["HOMENET_PENDING"] = os.path.join(backups, "pending")
        env["HOMENET_SNAPSHOT_DIR"] = backups
        env["HOMENET_LOADED_CONFIG"] = os.path.join(openclash, CONFIG_FILENAME)
        env["HOMENET_PROC_MEMINFO"] = os.path.join(base, "meminfo.txt")
        env["HOMENET_PROC_DIR"] = os.path.join(base, "proc")
        return env

    def _proc(self, base: str, openclash: str, cfg_path: str | None = None, with_f: bool = True) -> None:
        proc = os.path.join(base, "proc")
        pid_dir = os.path.join(proc, "123")
        os.makedirs(pid_dir, exist_ok=True)
        parts = [openclash + "/clash", "-d", openclash]
        if with_f and cfg_path:
            parts += ["-f", cfg_path]
        cmdline = "\x00".join(parts) + "\x00"
        _write_bin(os.path.join(pid_dir, "cmdline"), cmdline.encode("utf-8"))
        _write(os.path.join(proc, "uptime"), "100.00 50.00\n")
        stat_fields = ["123", "(clash)"] + ["0"] * 19 + ["50"]
        _write(os.path.join(pid_dir, "stat"), " ".join(stat_fields) + "\n")

    def _call(self, env: dict[str, str], stdin_text: str, *args: str) -> subprocess.CompletedProcess:
        reason = _impl.skip_reason()
        if reason:
            self.skipTest(reason)
        return subprocess.run(
            _impl.handler_argv(HANDLER, *args),
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )

    def _json_call(self, env: dict[str, str], method: str, args: str = "{}") -> tuple[dict, str]:
        proc = self._call(env, args, "call", method)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout), proc.stdout

    def _require_sh(self) -> None:
        if not SH:
            self.skipTest("POSIX sh is not available on this platform")

    def _snapshot(self, backups: str, name: str, payload: bytes, mode: int | None = None) -> None:
        path = os.path.join(backups, name)
        with open(path, "wb") as handle:
            handle.write(payload)
        if mode is not None:
            os.chmod(path, mode)

    def _audit(self, env: dict[str, str]) -> dict:
        audit, _raw = self._json_call(env, "audit")
        self.assertTrue(audit["ok"], audit)
        return audit

    # ------------------------------------------------------------------- tests
    def test_json_manifests_acl_and_menu_contract(self) -> None:
        acl = json.loads(_read(ACL_JSON))
        self.assertEqual(set(acl.keys()), set(({"luci-app-homenet": ("read", ("status", "audit", "snapshots", "task_status", "intent_get", "secret_list", "audit_v4", "render_report", "nezha_status")), "luci-app-homenet-diag": ("write", ("task_start_probe", "task_start_nezha_pull")), "luci-app-homenet-admin": ("write", ("task_start_sync", "task_start_apply", "task_start_rollback", "intent_set", "secret_set", "secret_delete", "inbound_rotate", "inbound_export", "nezha_import", "task_start_vps_deploy", "task_start_vps_cleanup", "task_start_acme_renew"))})))  # T-C G3: exactly 3 groups (read / diag / admin)  # T-C V2-1: + intent_get/secret_list (read), intent_set/secret_set/secret_delete (admin)  # T-C V2-2: + audit_v4/render_report (read)  # T-C V2-3: + inbound_rotate/inbound_export (admin)  # T-C V2-4: + nezha_status (read), task_start_nezha_pull (diag), nezha_import (admin)  # T-C V2-5: + task_start_vps_deploy (admin)  # B4: + task_start_vps_cleanup (admin)  # v1.3 B3b: + task_start_acme_renew (admin)
        group = acl["luci-app-homenet"]
        self.assertEqual(set(group.keys()), {"description", "read"})
        self.assertEqual(set(group["read"].keys()), {"ubus"})
        self.assertEqual({name: (set(acl[name][spec[0]]["ubus"].keys()), sorted(acl[name][spec[0]]["ubus"]["homenet"])) for name, spec in ({"luci-app-homenet": ("read", ("status", "audit", "snapshots", "task_status", "intent_get", "secret_list", "audit_v4", "render_report", "nezha_status")), "luci-app-homenet-diag": ("write", ("task_start_probe", "task_start_nezha_pull")), "luci-app-homenet-admin": ("write", ("task_start_sync", "task_start_apply", "task_start_rollback", "intent_set", "secret_set", "secret_delete", "inbound_rotate", "inbound_export", "nezha_import", "task_start_vps_deploy", "task_start_vps_cleanup", "task_start_acme_renew"))}).items()}, {name: ({"homenet"}, sorted(spec[1])) for name, spec in ({"luci-app-homenet": ("read", ("status", "audit", "snapshots", "task_status", "intent_get", "secret_list", "audit_v4", "render_report", "nezha_status")), "luci-app-homenet-diag": ("write", ("task_start_probe", "task_start_nezha_pull")), "luci-app-homenet-admin": ("write", ("task_start_sync", "task_start_apply", "task_start_rollback", "intent_set", "secret_set", "secret_delete", "inbound_rotate", "inbound_export", "nezha_import", "task_start_vps_deploy", "task_start_vps_cleanup", "task_start_acme_renew"))}).items()})  # T-C G3: per group ubus objects == {homenet} and exact method set; each method in exactly one group  # T-C V2-1: + intent_get/secret_list (read), intent_set/secret_set/secret_delete (admin)  # T-C V2-2: + audit_v4/render_report (read)  # T-C V2-3: + inbound_rotate/inbound_export (admin)  # T-C V2-4: + nezha_status (read), task_start_nezha_pull (diag), nezha_import (admin)  # T-C V2-5: + task_start_vps_deploy (admin)  # B4: + task_start_vps_cleanup (admin)  # v1.3 B3b: + task_start_acme_renew (admin)
        raw_acl = _read(ACL_JSON).lower()
        self.assertTrue(not any(m.startswith("task_start_") for m in group["read"]["ubus"]["homenet"]) and "write" not in group and all(set(acl[n].keys()) == {"description", "write"} for n in ({"luci-app-homenet": ("read", ("status", "audit", "snapshots", "task_status", "intent_get", "secret_list", "audit_v4", "render_report", "nezha_status")), "luci-app-homenet-diag": ("write", ("task_start_probe", "task_start_nezha_pull")), "luci-app-homenet-admin": ("write", ("task_start_sync", "task_start_apply", "task_start_rollback", "intent_set", "secret_set", "secret_delete", "inbound_rotate", "inbound_export", "nezha_import", "task_start_vps_deploy", "task_start_vps_cleanup", "task_start_acme_renew"))}) if n != "luci-app-homenet"))  # T-C G3: read group has no task_start_* and no write; write only in diag/admin  # T-C V2-1: + intent_get/secret_list (read), intent_set/secret_set/secret_delete (admin)  # T-C V2-2: + audit_v4/render_report (read)  # T-C V2-3: + inbound_rotate/inbound_export (admin)  # T-C V2-4: + nezha_status (read), task_start_nezha_pull (diag), nezha_import (admin)  # T-C V2-5: + task_start_vps_deploy (admin)  # B4: + task_start_vps_cleanup (admin)  # v1.3 B3b: + task_start_acme_renew (admin)
        self.assertNotIn('"file"', raw_acl)

        menu = json.loads(_read(MENU_JSON))
        self.assertEqual(
            set(menu.keys()),
            {
                "admin/services/homenet",
                "admin/services/homenet/overview",
                "admin/services/homenet/audit",
                "admin/services/homenet/console",
            },
        )
        root = menu["admin/services/homenet"]
        self.assertEqual(root["title"], "HomeNet")
        self.assertEqual(root["action"]["type"], "alias")
        self.assertEqual(root["action"]["path"], "admin/services/homenet/overview")
        overview = menu["admin/services/homenet/overview"]
        audit = menu["admin/services/homenet/audit"]
        self.assertEqual(overview["title"], "运行总览")
        self.assertEqual(overview["action"], {"type": "view", "path": "homenet/overview"})
        self.assertEqual(audit["title"], "安全审计与快照")
        self.assertEqual(audit["action"], {"type": "view", "path": "homenet/audit"})
        for entry in (root, overview, audit):
            self.assertEqual(entry["depends"], {"acl": ["luci-app-homenet"]})

    def test_list_and_status_contract(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            env = self._env(base, openclash, backups)

            listed = self._call(env, "", "list")
            self.assertEqual(listed.returncode, 0, listed.stderr)
            payload = json.loads(listed.stdout)
            self.assertEqual(payload, {"status": {}, "audit": {}, "snapshots": {}, "task_start_probe": {"scope": "string", "groups": "string"}, "task_start_sync": {}, "task_start_apply": {"generation_id": "string"}, "task_start_rollback": {"snapshot": "string"}, "task_status": {"task_id": "string"}, "intent_get": {}, "secret_list": {}, "intent_set": {"base_revision": 0, "intent": {}}, "secret_set": {"ref": "string", "type": "string", "value": "string", "fields": {}}, "secret_delete": {"ref": "string"}, "audit_v4": {}, "render_report": {"task_id": "string"}, "inbound_rotate": {"ref": "string", "protocol": "string", "ss_cipher": "string"}, "inbound_export": {"listener_id": "string", "endpoint_override": {}}, "nezha_status": {}, "task_start_nezha_pull": {}, "nezha_import": {"vps_id": 0, "nodes": []}, "task_start_vps_deploy": {"vps_id": 0, "protocol": "string", "port": 0, "sni": "string", "dest": "string", "host": "string", "path": "string", "transport": "string", "node_name": "string", "region": "string", "auto_import": True, "deploy_pat": "string"}, "task_start_vps_cleanup": {"vps_id": 0, "mode": "string", "protocol": "string", "confirm": "string", "deploy_pat": "string"}, "task_start_acme_renew": {"vps_id": 0, "host": "string", "force": True, "deploy_pat": "string"}})  # T-C G4: go only (sh handler removed); exact 8 methods + signatures  # T-C V2-1: + 5 v4 configuration methods  # T-C V2-2: + audit_v4/render_report; task_start_apply optional generation_id  # T-C V2-3: + inbound_rotate/inbound_export (admin)  # T-C V2-4: + nezha_status (read), task_start_nezha_pull (diag), nezha_import (admin)  # T-C V2-5: + task_start_vps_deploy (admin)  # B4: + task_start_vps_cleanup (admin)  # T-C v1.3 B2: task_start_vps_deploy += optional host/path/transport (vless-ws-tls)  # v1.3 B3b: + task_start_acme_renew (admin)
            for method in payload.values():
                self.assertIn(method, ({}, {"snapshot": "string"}, {"task_id": "string"}, {"base_revision": 0, "intent": {}}, {"ref": "string", "type": "string", "value": "string", "fields": {}}, {"ref": "string"}, {"generation_id": "string"}, {"ref": "string", "protocol": "string", "ss_cipher": "string"}, {"listener_id": "string", "endpoint_override": {}}, {"vps_id": 0, "nodes": []}, {"vps_id": 0, "protocol": "string", "port": 0, "sni": "string", "dest": "string", "host": "string", "path": "string", "transport": "string", "node_name": "string", "region": "string", "auto_import": True, "deploy_pat": "string"}, {"vps_id": 0, "mode": "string", "protocol": "string", "confirm": "string", "deploy_pat": "string"}, {"vps_id": 0, "host": "string", "force": True, "deploy_pat": "string"}, {"scope": "string", "groups": "string"}))  # T-C G4: go only {} / rollback snapshot / status task_id  # T-C V2-1: + 3 v4 signature shapes  # T-C V2-2: + apply generation_id shape (render_report reuses task_id)  # T-C V2-4: + nezha_import shape  # T-C V2-5: + task_start_vps_deploy shape  # T-C v1.3 B2: deploy shape += host/path/transport  # v1.3 B3b: + acme renew shape

            status, raw = self._json_call(env, "status")
            self.assertTrue(status["ok"])
            self.assertEqual(status["schema_version"], 1)
            self.assertEqual(status["source"], "ubus:homenet")
            self.assertRegex(status["collected_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            self.assertEqual(status["config"]["state"], "已配置")
            # No runtime core evidence -> configured but NOT loaded.
            self.assertEqual(status["config"]["loaded_state"], "未加载")
            self.assertTrue(status["config"]["secrets_present"])
            self.assertEqual(status["config"]["secrets_mode"], "600")
            self.assertEqual(status["runtime"]["state"], "失败")
            self.assertIsNone(status["runtime"]["pid"])
            self.assertEqual(status["memory"]["state"], "已加载")
            self.assertEqual(status["memory"]["total_kb"], "1000")
            self.assertEqual(status["memory"]["available_kb"], "400")
            self.assertEqual(status["oom"]["state"], "已加载")
            self.assertEqual(status["oom"]["count"], "1")
            self.assertEqual(status["uci"]["enable"], "1")
            self.assertEqual(status["uci"]["smart_enable"], "1")
            self.assertEqual(status["uci"]["core_type"], "Smart")
            self.assertEqual(status["uci"]["operation_mode"], "fake-ip")
            self.assertEqual(status["uci"]["mixed_port"], "7893")
            self.assertFalse(status["tx"]["state_present"])
            self.assertFalse(status["tx"]["pending_present"])
            self.assertFalse(status["tx"]["history_proven"])
            self.assertEqual(status["tx"]["state"], "未知")
            self.assertIsInstance(status["warnings"], list)

            for leaked in (
                "INJECTED_SECRET_VALUE",
                "-".join(["11111111", "2222", "4333", "8444", "555555555555"]),
                "INJECTED_TOKEN",
                "INJECTED_PASSWORD",
            ):
                self.assertNotIn(leaked, raw)

    def test_uci_whitelist_and_enum(self) -> None:
        self._require_sh()
        cases = [
            # (uci_values, expected uci dict)
            ({}, {"enable": "1", "smart_enable": "1", "core_type": "Smart",
                  "operation_mode": "fake-ip", "mixed_port": "7893"}),
            ({"enable": "2", "smart_enable": "0", "core_type": "bogus",
              "operation_mode": "weird", "mixed_port": "abc"},
             {"enable": None, "smart_enable": "0", "core_type": None,
              "operation_mode": None, "mixed_port": None}),
            ({"enable": "", "smart_enable": "", "core_type": "", "operation_mode": "",
              "mixed_port": ""},
             {"enable": None, "smart_enable": None, "core_type": None,
              "operation_mode": None, "mixed_port": None}),
            ({"mixed_port": "0"}, {"mixed_port": None}),
            ({"mixed_port": "1"}, {"mixed_port": "1"}),
            ({"mixed_port": "65535"}, {"mixed_port": "65535"}),
            ({"mixed_port": "65536"}, {"mixed_port": None}),
            ({"core_type": "Meta"}, {"core_type": "Meta"}),
            ({"operation_mode": "redir-host"}, {"operation_mode": "redir-host"}),
        ]
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            for values, expected in cases:
                env = self._env(base, openclash, backups, uci_values=values)
                status, _raw = self._json_call(env, "status")
                for key in ("enable", "smart_enable", "core_type", "operation_mode", "mixed_port"):
                    if key in expected:
                        self.assertEqual(status["uci"][key], expected[key], f"{key} for {values}")

    def test_audit_pools_isolation_and_snapshot_summary(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            env = self._env(base, openclash, backups)
            self._snapshot(backups, "openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz", b"latest")

            audit, raw = self._json_call(env, "audit")
            self.assertTrue(audit["ok"])
            pools = audit["pools"]
            direct = pools["direct"]
            relay = pools["relay"]
            self.assertEqual(direct["name"], DIRECT_POOL)
            self.assertEqual(relay["name"], RELAY_POOL)
            self.assertEqual(direct["type"], "fallback")
            self.assertEqual(relay["type"], "fallback")
            self.assertEqual(direct["filter"], "expected")
            self.assertEqual(relay["filter"], "expected")
            self.assertEqual(direct["state"], "已配置")
            self.assertNotIn("Self-Direct", raw)  # raw filter regex must not leak
            self.assertNotIn("Self-Relay", raw)
            sensitive = audit["sensitive_groups"]
            self.assertEqual(sensitive["paypal"]["name"], PAYPAL_GROUP)
            self.assertEqual(sensitive["risk"]["name"], RISK_GROUP)
            self.assertEqual(sensitive["ai"]["name"], AI_GROUP)
            self.assertIs(sensitive["paypal"]["isolated"], True)
            self.assertIs(sensitive["risk"]["isolated"], True)
            self.assertIs(sensitive["ai"]["isolated"], True)
            self.assertEqual(audit["rule_sets"]["in_config"], 2)
            self.assertEqual(audit["rule_sets"]["on_disk"], 2)
            self.assertEqual(audit["rule_sets"]["state"], "已配置")
            self.assertEqual(audit["ports"]["mixed_port"], "7893")
            self.assertEqual(audit["ports"]["listening"], "未知")
            # audit no longer enumerates snapshots.
            self.assertNotIn("snapshots", audit)

            finding_status = {f["id"]: f["status"] for f in audit["findings"]}
            self.assertEqual(finding_status["self_host_pools"], "pass")
            self.assertEqual(finding_status["sensitive_paypal"], "pass")
            self.assertEqual(finding_status["sensitive_risk"], "pass")
            self.assertEqual(finding_status["sensitive_ai"], "pass")
            self.assertEqual(finding_status["rule_sets"], "warn")  # configured but not loaded
            self.assertEqual(finding_status["runtime"], "warn")    # core not running
            self.assertNotIn("snapshots", finding_status)
            self.assertEqual(audit["summary"]["fail"], 0)
            self.assertEqual(audit["summary"]["pass"], 4)
            self.assertEqual(audit["summary"]["warn"], 2)
            for leaked in ("INJECTED_SECRET_VALUE", "INJECTED_TOKEN", "INJECTED_PASSWORD"):
                self.assertNotIn(leaked, raw)

            # snapshots is a separate single-enumeration call.
            snap, _ = self._json_call(env, "snapshots")
            self.assertTrue(snap["ok"])
            self.assertEqual(snap["total"], 1)
            self.assertGreater(snap["latest_epoch"], 0)
            self.assertIsNotNone(snap["latest_mtime"])
            self.assertEqual(len(snap["snapshots"]), 1)
            self.assertEqual(snap["snapshots"][0]["name"], "openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz")

    def test_sensitive_group_isolation_matrix(self) -> None:
        self._require_sh()

        def make(block: str) -> str:
            return _build_config(block)

        legal = (
            f'  - name: "{PAYPAL_GROUP}"\n'
            "    type: select\n"
            "    proxies:\n"
            f'      - "{DIRECT_POOL}"\n'
            "      - REJECT\n"
        )
        # A decoy whose name contains the target as a substring, placed first.
        substring_decoy = (
            '  - name: "跨区支付"\n'
            "    type: select\n"
            "    proxies:\n"
            "      - DIRECT\n"
        ) + legal
        extra_exit = (
            f'  - name: "{PAYPAL_GROUP}"\n'
            "    type: select\n"
            "    proxies:\n"
            f'      - "{DIRECT_POOL}"\n'
            '      - "🌐 默认代理"\n'
            "      - REJECT\n"
        )
        dynamic_use = (
            f'  - name: "{PAYPAL_GROUP}"\n'
            "    type: select\n"
            "    use:\n"
            "      - airport_primary\n"
            "    proxies:\n"
            f'      - "{DIRECT_POOL}"\n'
            "      - REJECT\n"
        )
        inline_use_list = (
            f'  - name: "{PAYPAL_GROUP}"\n'
            "    type: select\n"
            "    use: [airport_primary]\n"
            "    proxies:\n"
            f'      - "{DIRECT_POOL}"\n'
            "      - REJECT\n"
        )
        inline_use_scalar = (
            f'  - name: "{PAYPAL_GROUP}"\n'
            "    type: select\n"
            "    use: airport_primary\n"
            "    proxies:\n"
            f'      - "{DIRECT_POOL}"\n'
            "      - REJECT\n"
        )
        missing = ""  # no PayPal group at all

        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            cases = [
                ("legal", legal, True),
                ("substring_decoy", substring_decoy, True),
                ("extra_exit", extra_exit, False),
                ("dynamic_use", dynamic_use, False),
                ("inline_use_list", inline_use_list, False),
                ("inline_use_scalar", inline_use_scalar, False),
                ("missing", missing, None),
            ]
            for name, block, expected in cases:
                cfg = make(block)
                _write(os.path.join(openclash, "config", CONFIG_FILENAME), cfg)
                env = self._env(base, openclash, backups)
                audit = self._audit(env)
                sensitive = audit["sensitive_groups"]
                paypal = sensitive["paypal"]["isolated"]
                self.assertIs(paypal, expected, name)

    def test_audit_provider_count_ignores_later_sections(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            # A top-level mapping after rule-providers must not be absorbed into
            # the provider count (regression for the section-2 top-level exit).
            cfg = _build_config(_sensitive_ok_block()) + "hosts:\n  nameserver:\n"
            _write(os.path.join(openclash, "config", CONFIG_FILENAME), cfg)
            env = self._env(base, openclash, backups)
            audit, _ = self._json_call(env, "audit")
            self.assertEqual(audit["rule_sets"]["in_config"], 2)

    def test_snapshots_naming_no_body_read_and_errors(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            env = self._env(base, openclash, backups)
            good = b"a valid-ish gzip payload"
            self._snapshot(backups, "openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz", good)
            self._snapshot(backups, "openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz", b"broken-archive", mode=0o000)
            self._snapshot(backups, "openclash-backup-20260103-000000-3-12345678.tar.gz", b"not-a-gzip")
            # Excluded: unrelated / wrong naming.
            self._snapshot(backups, "unrelated-backup.tar.gz", b"x")
            self._snapshot(backups, "openclash-backup-20260104-000000-4-gggg.tar.gz", b"x")
            self._snapshot(backups, "openclash-backup-20260105-000000-5-1234.tar.gz", b"x")
            outside = os.path.join(base, "outside.bin")
            _write(outside, "outside")
            try:
                os.symlink(outside, os.path.join(backups, "evil.tar.gz"))
            except (OSError, NotImplementedError):
                pass

            payload, raw = self._json_call(env, "snapshots")
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["total"], 3)
            self.assertGreater(payload["latest_epoch"], 0)
            self.assertIsNotNone(payload["latest_mtime"])
            self.assertNotIn("summary", payload)
            by_name = {entry["name"]: entry for entry in payload["snapshots"]}
            self.assertEqual(
                set(by_name),
                {
                    "openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz",
                    "openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz",
                    "openclash-backup-20260103-000000-3-12345678.tar.gz",
                },
            )
            for entry in payload["snapshots"]:
                self.assertEqual(set(entry.keys()), {"name", "size", "mtime"})
                self.assertNotIn("checksum", entry)
                self.assertNotIn("summary", entry)
            self.assertEqual(by_name["openclash-backup-20260102-000000-2-bbbbbbbb.tar.gz"]["size"], len(b"broken-archive"))
            self.assertNotIn("evil.tar.gz", raw)
            self.assertNotIn("outside", raw)

            # Empty directory returns an empty list, not an error.
            empty_dir = os.path.join(base, "empty")
            os.makedirs(empty_dir, exist_ok=True)
            empty_env = dict(env)
            empty_env["HOMENET_SNAPSHOT_DIR"] = empty_dir
            empty_payload, _ = self._json_call(empty_env, "snapshots")
            self.assertTrue(empty_payload["ok"])
            self.assertEqual(empty_payload["total"], 0)
            self.assertEqual(empty_payload["snapshots"], [])

            # Missing directory still reports E_UNAVAILABLE.
            missing_env = dict(env)
            missing_env["HOMENET_SNAPSHOT_DIR"] = os.path.join(base, "absent")
            proc = self._call(missing_env, "{}", "call", "snapshots")
            self.assertEqual(proc.returncode, 0)
            missing = json.loads(proc.stdout)
            self.assertFalse(missing["ok"])
            self.assertEqual(missing["error"], "E_UNAVAILABLE")
            self.assertNotIn("absent", proc.stdout)


    def test_audit_does_not_touch_snapshot_dir(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            env = self._env(base, openclash, backups)
            env["HOMENET_SNAPSHOT_DIR"] = os.path.join(base, "no_such_snap_dir")

            # audit succeeds and produces strategy data without touching the
            # snapshot directory.
            audit, _ = self._json_call(env, "audit")
            self.assertTrue(audit["ok"])
            self.assertNotIn("snapshots", audit)
            self.assertIn("pools", audit)
            self.assertEqual(audit["summary"]["pass"], 4)

            # snapshots reports E_UNAVAILABLE for the missing directory.
            proc = self._call(env, "{}", "call", "snapshots")
            self.assertEqual(proc.returncode, 0)
            missing = json.loads(proc.stdout)
            self.assertFalse(missing["ok"])
            self.assertEqual(missing["error"], "E_UNAVAILABLE")

    def test_loaded_state_requires_runtime_evidence(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            audit_cfg = os.path.join(openclash, "config", CONFIG_FILENAME)

            # 1) stale file residual, no core -> configured, not loaded
            env = self._env(base, openclash, backups)
            status, _ = self._json_call(env, "status")
            self.assertEqual(status["config"]["state"], "已配置")
            self.assertEqual(status["config"]["loaded_state"], "未加载")

            # 2) core running and config matches -> loaded
            self._proc(base, openclash, audit_cfg)
            status, _ = self._json_call(env, "status")
            self.assertEqual(status["config"]["loaded_state"], "已加载")
            self.assertEqual(status["runtime"]["state"], "运行中")
            self.assertEqual(status["runtime"]["pid"], "123")

            # 3) core running but -f points elsewhere -> unknown (not loaded)
            other_cfg = os.path.join(openclash, "config", "other.yaml")
            _write(other_cfg, "rules: []\n")
            self._proc(base, openclash, other_cfg)
            status, _ = self._json_call(env, "status")
            self.assertEqual(status["config"]["loaded_state"], "未知")

            # 4) UCI selects another config; core -f matches it -> loaded
            _write(os.path.join(openclash, "config", CONFIG_FILENAME), "rules: []\n")
            _write(other_cfg, LOADED_CONFIG_SAMPLE)
            env_other = self._env(base, openclash, backups, uci_values={"config_path": other_cfg})
            self._proc(base, openclash, other_cfg)
            status, _ = self._json_call(env_other, "status")
            self.assertEqual(status["config"]["config_path"], other_cfg)
            self.assertEqual(status["config"]["loaded_state"], "已加载")

            # 5) core running with only -d (no -f) -> unknown, never guessed
            self._proc(base, openclash, with_f=False)
            status, _ = self._json_call(env_other, "status")
            self.assertEqual(status["config"]["loaded_state"], "未知")

    def test_oom_exit_status(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)

            # dmesg succeeds with no matches -> count 0, loaded, no warning
            env = self._env(base, openclash, backups, dmesg_ok=True, dmesg_oom=False)
            status, _ = self._json_call(env, "status")
            self.assertEqual(status["oom"]["state"], "已加载")
            self.assertEqual(status["oom"]["count"], "0")
            self.assertNotIn("dmesg_unavailable", status["warnings"])

            # dmesg fails -> count null, unknown, warning
            env_fail = self._env(base, openclash, backups, dmesg_ok=False)
            status, _ = self._json_call(env_fail, "status")
            self.assertEqual(status["oom"]["state"], "未知")
            self.assertIsNone(status["oom"]["count"])
            self.assertIn("dmesg_unavailable", status["warnings"])

    def test_stdin_rpc_and_unknown_method(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            env = self._env(base, openclash, backups)

            # no-arg / {} / null / extra params / JSON-RPC envelope are all
            # accepted via stdin; the request body is ignored, never treated as
            # business input.
            for args in (
                "",
                "{}",
                "null",
                '{"x":1}',
                '{"jsonrpc":"2.0","id":1,"method":"status","params":{}}',
                '{"x":1,"token":"IGNORED_TOKEN"}',
            ):
                proc = self._call(env, args, "call", "status")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                status = json.loads(proc.stdout)
                self.assertTrue(status["ok"])
                self.assertEqual(status["method"], "status")
                self.assertNotIn("IGNORED_TOKEN", proc.stdout)

            # unknown method still rejected with non-zero exit
            proc = self._call(env, "{}", "call", "token=INJECTED_TOKEN")
            self.assertNotEqual(proc.returncode, 0)
            error = json.loads(proc.stdout)
            self.assertFalse(error["ok"])
            self.assertEqual(error["error"], "E_USAGE")
            self.assertNotIn("INJECTED_TOKEN", proc.stdout)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
            self.assertNotIn("sh:", proc.stdout + proc.stderr)

    def test_redaction_on_hostile_state_and_error_paths(self) -> None:
        self._require_sh()
        bare_uuid = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])
        proxy_uri = "any" + "tls://user:INJECTED_PASSWORD@example.invalid:8443"
        sub_url = "https" + "://sub.example.invalid/path?token=INJECTED_TOKEN"
        key_header = "-----BEGIN " + "PRIVATE KEY-----"
        hostile = {
            "schema_version": 1,
            "snapshot": "/root/openclash_backups/openclash-backup-x.tar.gz",
            "generation_id": bare_uuid,
            "phase": sub_url,
            "note": key_header,
            "updated_at_utc": proxy_uri,
        }
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            env = self._env(base, openclash, backups)
            _write(os.path.join(backups, "tx-state.json"), json.dumps(hostile) + "\n", 0o600)

            status, raw = self._json_call(env, "status")
            self.assertTrue(status["tx"]["state_present"])
            self.assertEqual(status["tx"]["state"], "已加载")
            self.assertEqual(status["tx"]["generation_id"], "[REDACTED]")
            self.assertEqual(status["tx"]["phase"], "[REDACTED]")
            self.assertEqual(status["tx"]["updated_at_utc"], "[REDACTED]")
            for leaked in ("INJECTED_TOKEN", "INJECTED_PASSWORD", "PRIVATE KEY", "any" + "tls://", bare_uuid):
                self.assertNotIn(leaked, raw)

            proc = self._call(env, "{}", "call", "token=INJECTED_TOKEN")
            self.assertNotEqual(proc.returncode, 0)
            error = json.loads(proc.stdout)
            self.assertFalse(error["ok"])
            self.assertEqual(error["error"], "E_USAGE")
            self.assertNotIn("INJECTED_TOKEN", proc.stdout)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
            self.assertNotIn("sh:", proc.stdout + proc.stderr)

    def test_tx_field_strict_validation(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            env = self._env(base, openclash, backups)
            tx_path = os.path.join(backups, "tx-state.json")

            # Legit engine values pass through unchanged (no over-redaction).
            legit = {
                "phase": "STARTING",
                "generation_id": "gen-20260127-000000-123-abcdef12",
                "updated_at_utc": "2026-01-27T00:00:00Z",
            }
            _write(tx_path, json.dumps(legit) + "\n", 0o600)
            status, _ = self._json_call(env, "status")
            self.assertEqual(status["tx"]["phase"], "STARTING")
            self.assertEqual(status["tx"]["generation_id"], "gen-20260127-000000-123-abcdef12")
            self.assertEqual(status["tx"]["updated_at_utc"], "2026-01-27T00:00:00Z")

            # Bare 32-hex token, JWT and non-timestamp are redacted, never passed.
            hostile = {
                "phase": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature",
                "generation_id": "0123456789abcdef0123456789abcdef",
                "updated_at_utc": "not-a-time",
            }
            _write(tx_path, json.dumps(hostile) + "\n", 0o600)
            status, raw = self._json_call(env, "status")
            self.assertEqual(status["tx"]["phase"], "[REDACTED]")
            self.assertEqual(status["tx"]["generation_id"], "[REDACTED]")
            self.assertEqual(status["tx"]["updated_at_utc"], "[REDACTED]")
            for leaked in ("0123456789abcdef0123456789abcdef", "eyJhbGciOiJIUzI1NiJ9", "not-a-time"):
                self.assertNotIn(leaked, raw)

    def test_audit_config_path_confinement(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            env = self._env(base, openclash, backups)

            # 1) `..` traversal is rejected and never read.
            _write(os.path.join(base, "etc", "secret.txt"), "OUT_OF_TREE_SECRET\n")
            traversal = os.path.join(openclash, "..", "secret.txt")
            env_t = self._env(base, openclash, backups, uci_values={"config_path": traversal})
            status, raw = self._json_call(env_t, "status")
            self.assertIsNone(status["config"]["config_path"])
            self.assertEqual(status["config"]["state"], "未配置")
            self.assertNotIn("OUT_OF_TREE_SECRET", raw)

            # 2) final-component symlink escape is rejected.
            outside = os.path.join(base, "outside.yaml")
            _write(outside, "OUTSIDE_SECRET\n")
            linked = os.path.join(openclash, "linked.yaml")
            try:
                os.symlink(outside, linked)
            except (OSError, NotImplementedError):
                linked = None
            if linked:
                env_s = self._env(base, openclash, backups, uci_values={"config_path": linked})
                status, raw = self._json_call(env_s, "status")
                self.assertIsNone(status["config"]["config_path"])
                self.assertNotIn("OUTSIDE_SECRET", raw)

            # 3) intermediate symlink escape is rejected via readlink -f.
            outdir = os.path.join(base, "outdir")
            os.makedirs(outdir, exist_ok=True)
            _write(os.path.join(outdir, "config.yaml"), "OUTDIR_SECRET\n")
            sub_link = os.path.join(openclash, "sub")
            try:
                os.symlink(outdir, sub_link)
            except (OSError, NotImplementedError):
                sub_link = None
            if sub_link:
                env_i = self._env(
                    base, openclash, backups,
                    uci_values={"config_path": os.path.join(openclash, "sub", "config.yaml")},
                )
                status, raw = self._json_call(env_i, "status")
                self.assertIsNone(status["config"]["config_path"])
                self.assertNotIn("OUTDIR_SECRET", raw)

            # 4) UCI config_path empty -> LOADED_CONFIG fallback still applies.
            fallback = os.path.join(openclash, CONFIG_FILENAME)
            env_f = self._env(base, openclash, backups, uci_values={"config_path": None})
            status, _ = self._json_call(env_f, "status")
            self.assertEqual(status["config"]["config_path"], fallback)

    def test_audit_js_contract(self) -> None:
        js = _read(AUDIT_JS)
        self.assertIn("settle(", js)
        self.assertIn("snapshotsError", js)
        self.assertNotIn("Promise.all([ callAudit(), callSnapshots() ])", js)
        self.assertNotIn("checksum", js)
        self.assertNotIn("checksumBadge", js)
        # audit page no longer reads audit.snapshots; it uses the snapshots RPC.
        self.assertNotIn("audit.snapshots", js)
        self.assertIn("snapshots.latest_mtime", js)
        self.assertIn("snapshots.total", js)

    def test_luci1_controller_and_views(self) -> None:
        controller = _read(CONTROLLER_LUA)
        self.assertIn('module("luci.controller.homenet"', controller)
        self.assertIn("file_exists", controller)
        self.assertIn('io.open(path, "r")', controller)
        self.assertIn('file_exists("/www/luci-static/resources/rpc.js")', controller)
        self.assertNotIn('require "nixio', controller)
        self.assertIn("firstchild()", controller)
        self.assertIn('template("homenet/overview")', controller)
        self.assertIn('template("homenet/audit")', controller)

        for path in (OVERVIEW_HTM, AUDIT_HTM):
            tpl = _read(path)
            self.assertNotIn("io.popen", tpl)
            self.assertIn('pcall(util.ubus, "session", "access", {', tpl)
            self.assertIn("luci.jsonc", tpl)
            self.assertIn("pcdata", tpl)
            # templates never dump raw config / secret / provider material
            self.assertNotIn("OpenClash-v3", tpl)
            self.assertNotIn("secrets", tpl)
            self.assertNotIn("landing_nodes", tpl)

        # LuCI 1 audit template must show the CJK group name (g.name), not the
        # ASCII JSON key, for the sensitive-group table.
        audit_tpl = _read(AUDIT_HTM)
        self.assertIn("g and g.name", audit_tpl)
        self.assertNotIn("tostring(name)", audit_tpl)

        # Lua syntax check (skip when no luac binary, e.g. plain ubuntu CI).
        luac = shutil.which("luac")
        if luac:
            proc = subprocess.run([luac, "-p", CONTROLLER_LUA], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


    def test_json_encoding_of_control_chars(self) -> None:
        self._require_sh()
        with tempfile.TemporaryDirectory() as base:
            openclash, backups = self._tree(base)
            env = self._env(base, openclash, backups)

            hostile = base + "/evil\t\x01\"\\config.yaml"
            env["HOMENET_LOADED_CONFIG"] = hostile
            # TX_STATE carries CR/LF which json_escape intentionally strips.
            env["HOMENET_TX_STATE"] = base + "/tx\r\nstate.json"

            status, raw = self._json_call(env, "status")
            self.assertEqual(status["config"]["loaded_config"], hostile)
            self.assertEqual(status["tx"]["source"], base + "/txstate.json")
            self.assertNotIn("\t", raw)
            self.assertNotIn("\x01", raw)

    def test_protected_pool_template_contract(self) -> None:
        # Read-only guard: the two protected pools stay fallback + REJECT +
        # use: landing_nodes. Never modifies the template.
        tpl = _read(TEMPLATE)
        for pool_name in (RELAY_POOL, DIRECT_POOL):
            marker = f'- name: "{pool_name}"'
            self.assertIn(marker, tpl, pool_name)
            start = tpl.index(marker)
            nxt = tpl.find("- name:", start + 1)
            block = tpl[start:nxt if nxt != -1 else len(tpl)]
            self.assertIn("type: fallback", block, pool_name)
            self.assertIn("use:", block, pool_name)
            self.assertIn("- landing_nodes", block, pool_name)
            self.assertIn("proxies:", block, pool_name)
            self.assertIn("- REJECT", block, pool_name)
            self.assertNotIn("- DIRECT", block, pool_name)

    def test_sources_are_pure_lf(self) -> None:
        for path in ALL_SOURCES:
            self.assertTrue(os.path.isfile(path), f"missing {path}")
            with open(path, "rb") as handle:
                data = handle.read()
            self.assertNotIn(b"\r", data, f"CRLF detected in {path}")
            self.assertFalse(data.startswith(b"\xef\xbb\xbf"), f"BOM detected in {path}")

    def test_shell_syntax_and_shellcheck(self) -> None:
        self._require_sh()
        for path in (BUILD_SCRIPT,):
            proc = subprocess.run([SH, "-n", path], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
        if not SHELLCHECK:
            self.skipTest("shellcheck is not installed")
        proc = subprocess.run(
            [SHELLCHECK, "-s", "sh", "-S", "error", BUILD_SCRIPT],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_makefile_and_manifest_contract(self) -> None:
        makefile = _read(MAKEFILE)
        self.assertIn("PKGARCH:=all", makefile)
        # T-C (go engine): handler ships via the `homenet` package; jshn is no
        # longer a runtime dependency.
        for dependency in ("luci-base", "rpcd", "homenet"):
            self.assertIn(dependency, makefile)
        self.assertNotIn("+jshn", makefile)
        # P1-5: explicit Build/Prepare + empty Build/Compile must be present.
        self.assertIn("define Build/Prepare", makefile)
        self.assertIn("define Build/Compile", makefile)
        self.assertIn("$(PKG_BUILD_DIR)", makefile)
        # T-C (go engine): rpcd entry is a symlink to the Go backend and the
        # postinst reloads rpcd.
        self.assertIn("$(LN) " + RPCD_ENTRY_TARGET + " $(1)/" + RPCD_ENTRY, makefile)
        self.assertIn("rpcd reload", makefile)

        install_lines = re.findall(r"\$\(INSTALL_(BIN|DATA)\)\s+(\S+)\s+\$\(1\)/(\S+)", makefile)
        makefile_pairs = sorted(
            (dest, "0755" if kind == "BIN" else "0644") for kind, _src, dest in install_lines
        )
        self.assertEqual(makefile_pairs, sorted(EXPECTED_INSTALL))

        build = _read(BUILD_SCRIPT)
        manifest_match = re.search(r'MANIFEST="\n(.*?)\n"\n', build, re.S)
        self.assertIsNotNone(manifest_match, "MANIFEST block missing from build-ipk.sh")
        manifest_pairs = []
        for line in manifest_match.group(1).splitlines():
            if not line.strip():
                continue
            parts = line.split()
            if parts[0] == "symlink":
                # T-C (go engine): symlink entry asserted separately.
                self.assertEqual(parts[1], RPCD_ENTRY)
                self.assertEqual(parts[2], RPCD_ENTRY_TARGET)
                continue
            mode, rel = parts
            manifest_pairs.append((rel, mode))
        self.assertEqual(sorted(manifest_pairs), sorted(EXPECTED_INSTALL))

    def test_ipk_build(self) -> None:
        self._require_sh()
        if not shutil.which("tar") or not shutil.which("gzip"):
            self.skipTest("tar/gzip are required for the IPK build check")

        with tempfile.TemporaryDirectory() as base:
            out_dir = os.path.join(base, "out")
            proc = subprocess.run(
                [SH, BUILD_SCRIPT, out_dir],
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            ipk = os.path.join(out_dir, "luci-app-homenet_1.0.0-19_all.ipk")
            self.assertTrue(os.path.isfile(ipk), proc.stdout)

            with tarfile.open(ipk, "r:gz") as outer:
                names = [member.name for member in outer.getmembers()]
                normalized = [name[2:] if name.startswith("./") else name for name in names]
                self.assertEqual(sorted(normalized), ["control.tar.gz", "data.tar.gz", "debian-binary"])
                self.assertEqual(outer.extractfile("./debian-binary").read(), b"2.0\n")
                control_bytes = outer.extractfile("./control.tar.gz").read()
                data_bytes = outer.extractfile("./data.tar.gz").read()

            with tarfile.open(fileobj=io.BytesIO(control_bytes), mode="r:gz") as control:
                member = control.extractfile("./control")
                self.assertIsNotNone(member)
                control_text = member.read().decode("utf-8")
                # T-C (go engine): postinst script reloads rpcd.
                postinst = control.extractfile("./postinst")
                self.assertIsNotNone(postinst)
                postinst_text = postinst.read()
            self.assertIn("Package: luci-app-homenet", control_text)
            self.assertIn("Version: 1.0.0-19", control_text)
            self.assertIn("Architecture: all", control_text)
            self.assertIn("Depends: luci-base, rpcd, homenet", control_text)
            self.assertIn(b"rpcd reload", postinst_text)

            with tarfile.open(fileobj=io.BytesIO(data_bytes), mode="r:gz") as data:
                payload = []
                rpcd_entry_link = None
                for member in data.getmembers():
                    rel = member.name[2:] if member.name.startswith("./") else member.name
                    if member.issym():
                        if rel == RPCD_ENTRY:
                            rpcd_entry_link = member.linkname
                        continue
                    if not member.isfile():
                        continue
                    payload.append((rel, format(member.mode & 0o777, "04o")))
                    # T-C S3-1: www/ js/css are stripped at build time; the
                    # hn.css attribution survives in lines 1-2 and no shipped
                    # JS keeps a whole-line // comment or an indented line.
                    if rel.startswith("www/") and rel.endswith((".js", ".css")):
                        body = data.extractfile(member).read().decode("utf-8")
                        if rel.endswith("/hn.css"):
                            head = "\n".join(body.split("\n")[:2])
                            self.assertIn("nezha-dash", head)
                            self.assertIn("@hamster1963", head)
                        if rel.endswith(".js"):
                            for line in body.split("\n"):
                                self.assertFalse(line.startswith("//"), rel + ": " + line)
                                self.assertEqual(line, line.strip(), rel)
            self.assertEqual(sorted(payload), sorted(EXPECTED_INSTALL))
            # T-C (go engine): rpcd entry is a symlink to the Go backend.
            self.assertEqual(rpcd_entry_link, RPCD_ENTRY_TARGET)


    def test_sdk_makefile_strips_through_shared_helper(self) -> None:
        """PR-ENV-CHECK P2-3: build-ipk.sh and the SDK/feed Makefile run the one
        build-time helper strip.awk (no copy of the awk program anywhere); the
        helper lives in the package directory and is never installed. The
        Makefile install recipe is expanded by sh (HomeNetStrip + INSTALL_DATA,
        the SDK path cannot run in CI) and its www/ payload must be
        byte-identical to the one build-ipk.sh stages."""
        self._require_sh()
        helper = os.path.join(APP_DIR, "strip.awk")
        self.assertTrue(os.path.isfile(helper))
        makefile, build = _read(MAKEFILE), _read(BUILD_SCRIPT)
        self.assertIn('-f "$script_dir/strip.awk"', build)
        self.assertIn("-f ./strip.awk ./htdocs/$(2)", makefile)
        for text in (makefile, build):
            self.assertNotIn("STRIP_AWK", text)
            self.assertNotIn("function opener", text)
        self.assertNotIn("strip.awk", json.dumps(EXPECTED_INSTALL))
        define = re.search(r"define HomeNetStrip\n(.*?)\nendef", makefile, re.S)
        self.assertIsNotNone(define)
        recipe = re.search(r"define Package/luci-app-homenet/install\n(.*?)\nendef", makefile, re.S).group(1)
        calls = re.findall(r"\$\(call HomeNetStrip,(js|css),(\S+?)\)", recipe)
        www = sorted(rel for rel, _mode in EXPECTED_INSTALL if rel.startswith("www/") and rel.endswith((".js", ".css")))
        self.assertEqual(sorted("www/" + rel for _m, rel in calls), www)
        for mode, rel in calls:
            self.assertEqual(mode, "css" if rel.endswith(".css") else "js")
            self.assertIn("$(INSTALL_DATA) $(PKG_BUILD_DIR)/www/" + rel + " $(1)/www/" + rel, recipe)
            self.assertNotIn("./htdocs/" + rel + " $(1)", recipe)

        def expand(line: str, build_dir: str, dest: str) -> str:
            m = re.match(r"\$\(call HomeNetStrip,(js|css),(\S+?)\)$", line)
            if m:
                body = define.group(1).replace("$(1)", m.group(1)).replace("$(2)", m.group(2))
                body = body.replace("$(dir " + m.group(2) + ")", os.path.dirname(m.group(2)) + "/")
                return body.replace("$(PKG_BUILD_DIR)", build_dir)
            line = line.replace("$(PKG_BUILD_DIR)", build_dir).replace("$(1)", dest)
            # SDK $(INSTALL_DIR) / $(INSTALL_DATA) semantics with busybox-safe
            # tools (the OpenWrt rootfs has no install(1)).
            m = re.match(r"\$\(INSTALL_DIR\) (\S+)$", line)
            if m:
                return "mkdir -p " + m.group(1)
            m = re.match(r"\$\(INSTALL_DATA\) (\S+) (\S+)$", line)
            if m:
                return "cp " + m.group(1) + " " + m.group(2) + " && chmod 0644 " + m.group(2)
            return line.replace("$(LN)", "ln -sf")

        with tempfile.TemporaryDirectory() as base:
            build_dir, dest, out_dir = (os.path.join(base, d) for d in ("build", "dest", "out"))
            os.makedirs(build_dir)
            script = "set -e\n" + "\n".join(expand(l.strip(), build_dir, dest) for l in recipe.splitlines() if l.strip()) + "\n"
            proc = subprocess.run([SH, "-c", script], cwd=APP_DIR, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            proc = subprocess.run([SH, BUILD_SCRIPT, out_dir], capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            (ipk,) = [os.path.join(out_dir, f) for f in os.listdir(out_dir) if f.endswith(".ipk")]
            with tarfile.open(ipk, "r:gz") as outer:
                data_bytes = outer.extractfile("./data.tar.gz").read()
            with tarfile.open(fileobj=io.BytesIO(data_bytes), mode="r:gz") as data:
                staged = {m.name[2:]: data.extractfile(m).read() for m in data.getmembers()
                          if m.isfile() and m.name[2:].startswith("www/")}
            for rel in www:
                with open(os.path.join(dest, rel), "rb") as handle:
                    sdk = handle.read()
                with open(os.path.join(APP_DIR, "htdocs", rel[len("www/"):]), "rb") as handle:
                    src = handle.read()
                self.assertEqual(sdk, staged[rel], rel)
                self.assertLess(len(sdk), len(src), rel + " was not stripped")
                self.assertEqual(format(os.stat(os.path.join(dest, rel)).st_mode & 0o777, "04o"), "0644")
            self.assertFalse(os.path.exists(os.path.join(dest, "strip.awk")))
            # A guard failure in the helper stops the SDK recipe too.
            bad = os.path.join(base, "bad.js")
            with open(bad, "w", encoding="utf-8") as handle:
                handle.write("var a = `x`;\n")
            proc = subprocess.run([SH, "-c", "set -e; awk -v mode=js -v rel=www/bad.js -f ./strip.awk " + shlex.quote(bad) + " > /dev/null"],
                                  cwd=APP_DIR, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("strip guard (js) www/bad.js:1: backtick", proc.stderr)

if __name__ == "__main__":
    unittest.main()
