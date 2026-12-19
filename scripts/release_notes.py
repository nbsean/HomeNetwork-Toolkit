#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Render the draft from the audited manifest and the tagged source tree."""
from __future__ import annotations

from pathlib import Path
import re
import sys
from urllib.parse import unquote

if __package__:
    from .release_docs import PACKAGES, install_block
else:
    from release_docs import PACKAGES, install_block


def link_changes(root, version, base):
    log = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    sections = re.findall(r"^## " + re.escape(version) + r"[ \t]*\n(.*?)(?=^## |\Z)", log, re.M | re.S)
    if len(sections) != 1 or not re.search(r"^- ", sections[0], re.M):
        raise ValueError("Missing or duplicate release notes for " + version)

    def link(match):
        target = match[1]
        if target.startswith("https://"):
            return match[0]
        path, _, fragment = target.partition("#")
        if not path:
            path = "CHANGELOG.md"
        doc = root / path
        if (not re.fullmatch(r"[\w./-]+", path) or ".." in path.split("/")
                or path.startswith("/") or not doc.resolve().is_relative_to(root.resolve()) or not doc.is_file()):
            raise ValueError("Invalid release note link: " + target)
        if fragment:
            headings = re.findall(r"^#{1,6} +(.+)$", doc.read_text(encoding="utf-8"), re.M)
            anchors = {re.sub(r"[^\w -]", "", h.strip().lower()).replace(" ", "-") for h in headings}
            if unquote(fragment) not in anchors:
                raise ValueError("Missing release note anchor: " + fragment)
        return "](" + base + path + ("#" + fragment if fragment else "") + ")"

    return re.sub(r"\]\(([^)]+)\)", link, sections[0].strip())


def render(root, repo, manifest):
    version = (root / "VERSION").read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
        raise ValueError("Invalid version or repository")
    base = f"https://github.com/{repo}/blob/v{version}/"
    changes = link_changes(root, version, base)
    guide = "docs/getting-started.md"
    block = install_block(root, PACKAGES, version, guide)
    if block not in (root / guide).read_text(encoding="utf-8"):
        raise ValueError("Update the generated installation guide")
    names = {line.split("  ", 1)[1] for line in manifest.splitlines()}
    prefix = f"homenet_{version}-1_"
    arches = sorted(n[len(prefix):-4] for n in names if n.startswith(prefix) and n.endswith(".ipk"))
    if not arches or not {"LICENSE", "THIRD_PARTY_NOTICES.md"} <= names:
        raise ValueError("Missing packages or license files")
    for arch in arches:
        files = re.findall(r"[\w.-]+\.ipk", block.replace("${ARCH}", arch))
        if len(files) != len(PACKAGES) or not set(files + [f"homenet-access_{version}-1_{arch}.ipk"]) <= names:
            raise ValueError("Package example differs from the release manifest")
    supported = "、".join(f"`{a}`" for a in arches)
    return f"""## HomeNetwork-Toolkit v{version}

### 本版更新

{changes}

### 安装与升级

先通过 `opkg print-architecture` 核对设备架构。支持 {supported}。

推荐使用[安装脚本]({base}scripts/install-openwrt.sh)自动选包并校验。已有设备可用 `--backup-only` 独立备份，或用 `--protect` 保护升级。离线安装和续装请先阅读[安装指南]({base}{guide})。

手动安装时，将对应架构的主包、两个通用包和可信的 `sha256sums` 置于同一目录。修改下方 ARCH 后同步安装，勿加 `--force-*`。

{block}

未安装接入包的设备可直接升级基础组件。旧 WireGuard 接入包不能原地替换，安装器会在写包前停止。请先保留独立管理通道和备份，用原版撤销接管并卸载旧接入包。不要强制覆盖。

新装可选 `--with-access`，需已安装系统 Tailscale。同类接入包随安装脚本升级。使用出口前请登录、发布并在后台批准，再由客户端选择。

### 校验、许可与源码

两次独立离线构建逐字节一致。下载全部附件后可运行 `sha256sum -c sha256sums`。

本项目采用 GPL-3.0-or-later。详见 [LICENSE]({base}LICENSE) 和 [THIRD_PARTY_NOTICES.md]({base}THIRD_PARTY_NOTICES.md)。对应源码见标签 `v{version}` 及本页的源码压缩包，附[构建脚本]({base}scripts/release-build.sh)。"""


if __name__ == "__main__":
    print(render(Path(__file__).resolve().parents[1], sys.argv[1], Path(sys.argv[2]).read_text(encoding="utf-8")))
