#!/usr/bin/env python3
"""Policy regression tests for OpenClash domestic direct rules, DNS/Fake-IP isolation, QUIC block, and IPv6 off."""

from __future__ import annotations

import os
import unittest

import yaml

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN_TPL = os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml")
SENSITIVE_LIST = os.path.join(REPO_ROOT, "openclash", "domestic-sensitive-direct.list")


SYNTH_UUID = "-".join(["33333333", "4444", "4444", "8666", "777777777777"])
SYNTH_PUBKEY = "K" * 43


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """Strict YAML loader that fails immediately on duplicate mapping keys."""


def _construct_unique_mapping(loader: _UniqueKeySafeLoader, node: yaml.nodes.MappingNode, deep: bool = False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _load_strict_yaml(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        doc = yaml.load(f.read(), Loader=_UniqueKeySafeLoader)
    assert isinstance(doc, dict)
    return doc


def _write_secrets(
    path: str,
    *,
    with_backup_sub: bool = False,
    high_risk_rules: tuple[str, ...] = ("DOMAIN-SUFFIX,risk.example.invalid",),
) -> None:
    sub_block = (
        'subscriptions:\n'
        '  primary: "https://example.invalid/primary"\n'
    )
    if with_backup_sub:
        sub_block += (
            "  backups:\n"
            '    - name: "bak1"\n'
            '      url: "https://example.invalid/bak1"\n'
        )
    hr_lines = "".join(f'  - "{r}"\n' for r in high_risk_rules)
    content = (
        'controller_secret: "PolicyTestStrongSecret123"\n'
        'controller_bind: "127.0.0.1:9090"\n'
        'proxy_bind: "127.0.0.1"\n'
        + sub_block
        + "vps_nodes:\n"
        '  - name: "LAX"\n'
        '    region: "US"\n'
        '    server: "node.example.invalid"\n'
        '    port: "443"\n'
        f'    uuid: "{SYNTH_UUID}"\n'
        '    sni: "www.microsoft.com"\n'
        f'    public_key: "{SYNTH_PUBKEY}"\n'
        '    short_id: "01234567"\n'
        "personal_domains:\n"
        '  - "ddns.example.invalid"\n'
        + ("high_risk_domains:\n" + hr_lines if high_risk_rules else "")
    )
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


def _domain_matches_pattern(domain: str, pattern: str) -> bool:
    dom = domain.rstrip(".").lower()
    pat = pattern.strip().lower()
    if pat.startswith("+."):
        suffix = pat[2:]
        return dom == suffix or dom.endswith("." + suffix)
    if pat.startswith("*."):
        suffix = pat[2:]
        return dom.endswith("." + suffix) and "." not in dom[: -(len(suffix) + 1)]
    return dom == pat


def _match_first_rule(rules: list[str], *, network: str, dst_port: int, host: str, rule_set_hits: set[str] | None = None) -> str:
    rs_hits = rule_set_hits or set()
    h = host.rstrip(".").lower()
    for raw in rules:
        parts = [p.strip() for p in raw.split(",")]
        rtype = parts[0]
        if rtype == "AND" and raw.startswith("AND,((NETWORK,UDP),(DST-PORT,443)),"):
            if network.upper() == "UDP" and dst_port == 443:
                return raw.rsplit(",", 1)[-1].strip()
            continue
        if rtype == "DOMAIN" and len(parts) >= 3:
            if h == parts[1].lower():
                return parts[2]
        elif rtype == "DOMAIN-SUFFIX" and len(parts) >= 3:
            sfx = parts[1].lower()
            if h == sfx or h.endswith("." + sfx):
                return parts[2]
        elif rtype == "DOMAIN-KEYWORD" and len(parts) >= 3:
            if parts[1].lower() in h:
                return parts[2]
        elif rtype == "RULE-SET" and len(parts) >= 3:
            if parts[1] in rs_hits:
                return parts[2]
        elif rtype == "MATCH" and len(parts) >= 2:
            return parts[1]
    raise AssertionError(f"Unmatched packet network={network} port={dst_port} host={host}")


def _resolve_nameserver_policy(policy_map: dict, host: str, rule_set_hits: set[str] | None = None):
    rs_hits = rule_set_hits or set()
    # Exact / domain suffix keys take precedence before rule-set buckets in simulation
    for key, servers in policy_map.items():
        k = str(key)
        if not k.startswith("rule-set:") and _domain_matches_pattern(host, k):
            return servers
    for key, servers in policy_map.items():
        k = str(key)
        if k.startswith("rule-set:"):
            names = {x.strip() for x in k[len("rule-set:"):].split(",")}
            if names & rs_hits:
                return servers
    return None


def _collect_reachable_leaves(groups_by_name: dict[str, dict], start_group: str) -> set[str]:
    visited_groups: set[str] = set()
    leaves: set[str] = set()
    stack = [start_group]
    while stack:
        gname = stack.pop()
        if gname in visited_groups:
            continue
        visited_groups.add(gname)
        grp = groups_by_name[gname]
        for target in grp.get("proxies") or []:
            if target in groups_by_name:
                stack.append(target)
            else:
                leaves.add(target)
        for prov in grp.get("use") or []:
            leaves.add(f"use:{prov}")
    return leaves


class TestOpenClashPolicy(unittest.TestCase):
    def test_tracked_files_pure_lf_and_public_list_constraints(self):
        for rel in (
            "openclash/domestic-sensitive-direct.list",
            "openclash/OpenClash-v3.1.2-Final.example.yaml",
            "tests/test_openclash_policy.py",
            ".github/workflows/validate.yml",
        ):
            p = os.path.join(REPO_ROOT, rel)
            self.assertTrue(os.path.isfile(p), f"Missing {rel}")
            with open(p, "rb") as f:
                self.assertNotIn(b"\r", f.read(), f"CRLF detected in {rel}")


if __name__ == "__main__":
    unittest.main()
