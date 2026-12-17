#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""G3 ACL contract (ruling C.3, scheme A): every registered ubus method of
the go rpcd backend belongs to exactly one of the 3 ACL groups, and the
read group grants no task_start_* method and no write access.

The registered method set is the go backend's `list` output when
HOMENET_GO_BINARY is available; it is always cross-checked against the
static expectation so the test never silently passes on an empty set.
"""

from __future__ import annotations

import json
import os
import subprocess
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACL_JSON = os.path.join(REPO_ROOT, "luci-app-homenet", "root", "usr", "share", "rpcd", "acl.d", "luci-app-homenet.json")

READ_GROUP = "luci-app-homenet"
EXPECTED = {
    READ_GROUP: ("read", {"status", "snapshots", "task_status", "intent_get", "secret_list", "audit_v4", "render_report", "nezha_status", "web_config", "adopt_preview", "sub_status", "service_rules"}),  # T-C V2-1  # T-C V2-2  # T-C V2-4
    "luci-app-homenet-diag": ("write", {"task_start_probe", "task_start_nezha_pull", "task_start_data_refresh", "task_start_sub_update"}),  # T-C V2-4
    "luci-app-homenet-admin": ("write", {"task_start_sync", "task_start_apply", "task_start_rollback", "intent_set", "secret_set", "secret_batch", "secret_delete", "inbound_rotate", "inbound_export", "inbound_network", "access_grant", "access_manage", "network_review", "dns_reconnect", "media_unpin", "nezha_import", "task_start_acme_renew", "web_config_set", "task_start_adopt", "task_start_adopt_restore", "task_start_vps_discover", "task_start_vps_nodes"}),  # T-C V2-1  # T-C V2-3  # T-C V2-4  # T-C V2-5  # B4
}
GO_METHODS = set().union(*(m for _, m in EXPECTED.values()))


def _acl() -> dict:
    with open(ACL_JSON, encoding="utf-8") as fh:
        return json.load(fh)


# T-C v1.3 S2-C: the read group may also read the homenet_web UCI section
# (status card launcher port): exactly ubus uci.get + uci ["homenet_web"].
LAUNCHER_UCI = {"uci": ["homenet_web"], "ubus_uci": ["get"], "ubus_session": ["access"]}


def _group_methods(group: dict) -> list[str]:
    out: list[str] = []
    for mode in ("read", "write"):
        ubus = group.get(mode, {}).get("ubus", {})
        for obj, methods in ubus.items():
            if mode == "read" and obj == "uci":
                assert methods == LAUNCHER_UCI["ubus_uci"], f"unexpected uci methods {methods}"
                continue
            if mode == "read" and obj == "session":  # v1.5.0 PR L: embedded console ACL-refusal check
                assert methods == LAUNCHER_UCI["ubus_session"], f"unexpected session methods {methods}"
                continue
            assert obj == "homenet", f"unexpected ubus object {obj}"
            out.extend(methods)
    return out


def _registered_methods() -> set[str]:
    binary = os.environ.get("HOMENET_GO_BINARY", "")
    if binary and os.path.isfile(binary):
        out = subprocess.run([binary, "__rpcd", "list"], capture_output=True, text=True, timeout=30, check=True).stdout
        return set(json.loads(out))
    return set(GO_METHODS)


class TestAclGroups(unittest.TestCase):
    def test_every_registered_method_in_exactly_one_group(self) -> None:
        acl = _acl()
        registered = _registered_methods()
        self.assertEqual(registered, GO_METHODS)
        owners: dict[str, list[str]] = {}
        for name, group in acl.items():
            for m in _group_methods(group):
                owners.setdefault(m, []).append(name)
        for m in registered:
            self.assertEqual(len(owners.get(m, [])), 1, f"{m} owners: {owners.get(m)}")
        self.assertEqual(set(owners), registered, "ACL grants an unregistered method")
        for name, methods in owners.items():
            self.assertEqual(len(methods), len(set(methods)), f"{name} listed twice")

    def test_groups_modes_and_exact_sets(self) -> None:
        acl = _acl()
        self.assertEqual(set(acl), set(EXPECTED))
        for name, (mode, methods) in EXPECTED.items():
            group = acl[name]
            self.assertEqual(set(group), {"description", mode}, name)
            if name == READ_GROUP:  # T-C v1.3 S2-C
                self.assertEqual(set(group[mode]), {"ubus", "uci"})
                self.assertEqual(group[mode]["uci"], LAUNCHER_UCI["uci"])
                self.assertEqual(group[mode]["ubus"]["uci"], LAUNCHER_UCI["ubus_uci"])
            else:
                self.assertEqual(set(group[mode]), {"ubus"})
                self.assertNotIn("uci", group[mode]["ubus"])
            self.assertEqual(set(_group_methods(group)), methods, name)

    def test_read_group_has_no_task_start_and_no_write(self) -> None:
        group = _acl()[READ_GROUP]
        self.assertNotIn("write", group)
        self.assertFalse([m for m in _group_methods(group) if m.startswith("task_start_")])
        raw = json.dumps(group).lower()
        self.assertNotIn('"file"', raw)


if __name__ == "__main__":
    unittest.main()
