# SPDX-License-Identifier: GPL-3.0-or-later
"""Render release-owned Markdown blocks in memory. No network or checkout writes."""
from __future__ import annotations

import json
import re

PACKAGES = ("packaging/homenet", "homenet-web", "luci-app-homenet")
FEATURES = "scripts/doc-features.json"
INSTALL = ("README.md", "README.en.md", "docs/getting-started.md")
CONSOLE = "docs/homenet-web.md"
HOME = "docs/index.md"


def block(text, name, value):
    start = f"<!-- release:{name} -->"
    end = f"<!-- /release:{name} -->"
    before, _, rest = text.partition(start)
    content, stop, after = rest.partition(end)
    if (not stop or text.count(start) != 1 or text.count(end) != 1
            or "<!-- release:" in content or "<!-- /release:" in content):
        raise ValueError(f"Missing, duplicate or nested document markers: {name}")
    return f"{before}{start}\n\n{value}\n\n{end}{after}"


def version_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise ValueError("Expected X.Y.Z in feature metadata")
    return tuple(map(int, value.split(".")))


def features(root, version, methods, outputs):
    # Resolve pending milestones once, in the same change as the first version bump.
    rows = json.loads((root / FEATURES).read_bytes())
    current = version_key(version)
    lines = ["| 功能 | 首次支持 |", "|---|---|"]
    changed = False
    seen = set()
    if not isinstance(rows, list) or not rows:
        raise ValueError("Empty feature catalog")
    for row in rows:
        key = "since" if "since" in row else "after"
        if set(row) != {"name", "method", key} or row["method"] not in methods:
            raise ValueError("Invalid feature or missing ACL method")
        name = row["name"]
        if not re.fullmatch(r"[\w ·、/+.-]+", name) or name in seen:
            raise ValueError("Invalid or duplicate feature label")
        seen.add(name)
        milestone = version_key(row[key])
        if milestone > current:
            raise ValueError("Feature version exceeds VERSION")
        if key == "after" and current > milestone:
            del row["after"]
            row["since"] = version
            changed = True
        label = "v" + row["since"] if "since" in row else "待发布"
        lines.append(f"| {name} | {label} |")
    if changed:
        entries = [json.dumps(row, ensure_ascii=False) for row in rows]
        outputs[FEATURES] = ("[\n  " + ",\n  ".join(entries) + "\n]\n").encode()
    return "\n".join(lines)


def permissions(acl):
    groups = acl["groups"]
    package = "homenet-web"
    names = acl["packages"][package]["group_names"]
    if set(groups) != set(names) or set(groups) != {"read", "diag", "admin"}:
        raise ValueError("Review changed ACL groups before publishing")
    methods = set()
    rows = []
    for key in ("read", "diag", "admin"):
        items = groups[key]["methods"]
        if not items or groups[key]["acl_mode"] != ("read" if key == "read" else "write"):
            raise ValueError("Invalid ACL mode or empty group")
        for item in items:
            if not re.fullmatch(r"[a-z][a-z_0-9]*", item) or item in methods:
                raise ValueError("Invalid or duplicate method in ACL")
            methods.add(item)
        group = names[key]
        if not re.fullmatch(r"[a-z0-9-]+", group):
            raise ValueError("Invalid Web group name")
        listing = "、".join(f"`{m}`" for m in items)
        rows.append(f"| `{group}`（{len(items)}） | {listing} |")
    extra = acl["package_extras"][package]["read"]["ubus"]
    extras = "、".join(f"`{obj}.{m}`" for obj, values in extra.items() for m in values)
    return "\n".join([f"| 权限组 | HomeNet 接口（共 {len(methods)} 个） |", "|---|---|",
                      *rows, "", f"只读组另含 {extras}，不计入上表。"]), methods


def install_block(root, packages, version, path):
    files = []
    guide = path == "docs/getting-started.md"
    for package in packages:
        script = (root / package / "build-ipk.sh").read_text(encoding="utf-8")
        fields = dict(re.findall(r"^PKG_(NAME|RELEASE|ARCH)=([a-z0-9_-]+)$", script, re.M))
        name = fields["NAME"]
        if name != package.split("/")[-1] or not fields["RELEASE"].isdigit():
            raise ValueError("Invalid IPK package metadata")
        arch = fields.get("ARCH") if name != "homenet" else ("${ARCH}" if guide else "aarch64_cortex-a53")
        if not arch:
            raise ValueError("Missing IPK architecture")
        files.append(f"{name}_{version}-{fields['RELEASE']}_{arch}.ipk")
    if guide:
        args = " ".join('"' + f + '"' if "$" in f else f for f in files)
        return """```sh
(
  set -eu
  ARCH=aarch64_cortex-a53
  set -- %s
  for pkg do
    hash=$(awk -v name="$pkg" '$2 == name { n++; h=$1 } END { if (n != 1) exit 1; print h }' sha256sums)
    printf '%%s  %%s\\n' "$hash" "$pkg" | sha256sum -c -
  done
  opkg install "./$1" "./$2" "./$3"
)
```""" % args
    comment = "先在路由器确认架构" if path == "README.md" else "Check your router architecture first"
    cmd = " \\\n  ".join("./" + f for f in files)
    return f"```sh\n# {comment}\nopkg print-architecture\nopkg install {cmd}\n```"


def documentation(root, packages, version):
    outputs = {}
    acl = json.loads((root / "contracts/acl-groups.json").read_bytes())
    table, methods = permissions(acl)
    catalog = features(root, version, methods, outputs)
    contract = acl["x-contract-version"]
    if type(contract) is not int or contract < 1:
        raise ValueError("Invalid ACL contract version")
    for path in (*INSTALL, CONSOLE, HOME, "luci-app-homenet/README.md"):
        text = (root / path).read_text(encoding="utf-8")
        if path in INSTALL:
            text = block(text, "install", install_block(root, packages, version, path))
            text, count = re.subn(r"(?<=--version v)\d+\.\d+\.\d+", version, text)
            if count != 1:
                raise ValueError(f"Expected one installer tag in {path}")
        if path == CONSOLE:
            text = block(block(text, "acl", table), "features", catalog)
        if path in INSTALL[:2] or path == "luci-app-homenet/README.md":
            text, count = re.subn(r"(?<=契约 )\d+|(?<=Contract )\d+", str(contract), text)
            if not count:
                raise ValueError(f"Missing contract reference in {path}")
        if path == HOME:
            text = block(text, "version", f"**文档版本 v{version}** · [功能版本](./homenet-web.md#feature-versions)")
        if path in INSTALL[:2]:
            title = "功能版本" if path == "README.md" else "Feature availability"
            text = block(text, "version", f"**v{version}** · [{title}](docs/homenet-web.md#feature-versions)")
        outputs[path] = text.encode()
    return outputs
