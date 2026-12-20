<div align="center">

# HomeNetwork-Toolkit

**Declarative OpenClash / Mihomo operations toolkit for OpenWrt home routers**

[![Release](https://img.shields.io/github/v/release/nbsean/HomeNetwork-Toolkit?style=flat-square&label=Release)](https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest)
[![License](https://img.shields.io/github/license/nbsean/HomeNetwork-Toolkit?style=flat-square&color=blue)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/nbsean/HomeNetwork-Toolkit/validate.yml?branch=main&style=flat-square&label=CI)](https://github.com/nbsean/HomeNetwork-Toolkit/actions/workflows/validate.yml)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-21.02%20%7C%2023.05%20%7C%2024.10-00B5E2?style=flat-square)](https://openwrt.org/)
[![Go](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)

[简体中文](README.md) · **English**

[Docs](https://nbsean.github.io/HomeNetwork-Toolkit/) · [Quick Start](#quick-start) · [Console Preview](#console-preview) · [Key Features](#key-features) · [Architecture](#architecture) · [Upgrading](#upgrading) · [Security & License](#security-and-backups)

<!-- release:version -->

**v4.15.0** · [Feature availability](docs/homenet-web.md#feature-versions)

<!-- /release:version -->

</div>

---

**HomeNetwork-Toolkit** brings **declarative intent management** to OpenClash (Mihomo core) on OpenWrt routers. Describe the policy you want; `homenet` compiles and verifies it, then publishes it to your router inside a **snapshot-backed, probed, auto-rolling-back transaction**.

> [!IMPORTANT]
> Built for individuals running OpenClash on low-memory OpenWrt routers. It is **not** a proxy core, subscription service, or general firewall manager: it never replaces OpenClash or Mihomo, and **leaves the router firewall unchanged by default**. The optional [`homenet-access` package](docs/homenet-web.md#dedicated-access) manages Tailscale exit forwarding after confirmation (VPS node management only adds/removes the port rules it created for its Docker and host nodes, leaving SSH and all other rules untouched).

## ✨ Highlights

- **Custom routes**. Use a direct VPS or a subscription as a single first hop. Choose fallback or blocking separately for the first hop and the exit. Fast recovery schedules extra checks on failure.

- **Streaming routes and recovery**. Choose and order exit pools, subscriptions or regions separately for YouTube, Netflix and other streaming services. Choose whether to fall back or block traffic when all candidates fail. Site-specific checks are opt-in for each group. [Configure streaming routes](docs/homenet-web.md#media-exits)

- **Routing diagnostics and bulk editing**. Preview priority changes before enabling layered routing. Compare running rules, test DNS, review subscription changes and organize local nodes in batches. [Console guide](docs/homenet-web.md)

- **Declarative Compilation, Zero Hand-Edited YAML**: Maintain `intent.json` and `secrets.yaml` only. The compiler verifies cycle-free graphs, dialer constraints, and sensitive-group isolation before staging an immutable generation.
- **Per-service routing**. Assign services to the AI group, high-quality IP group or a custom pool. Keep individual exceptions or review and transfer them together. Domain DNS policies follow the selected exits. [Routing and failover guide](docs/homenet-web.md#service-routing)
- **Transactional Apply & Auto-Rollback**: `apply` locks, takes an allowlisted snapshot (with `.sha256`), publishes atomically, and probes health. Failed health checks trigger a rollback attempt. Routine subscription and rule edits use hot reload when possible. Some connections may need to reconnect.
- **Lightweight Standalone Console (`homenet-web`)**: Prebuilt offline SPA served by a LAN-only `uhttpd` instance (default port `8090`). Requires **no Python, Node.js, or bash** on the router; supports Light/Dark themes and Chinese/English UI.
- **Out-of-the-Box Adopt or Create**: Already using OpenClash? Preview every migrated item read-only and adopt in one click (fully reversible). Starting fresh? Paste a subscription link to generate a working setup immediately.

---

<a id="console-preview"></a>

## 🖥️ Console Preview

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/console-overview-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/console-overview.png">
    <img alt="HomeNet Console Overview" src="docs/assets/console-overview.png" width="92%">
  </picture>
</p>

<details>
<summary>More screenshots (Routes &amp; Subscriptions · Remote Access · Maintenance &amp; Sync)</summary>
<br>
<p align="center">
  <img alt="Routes and subscriptions (traffic bars, landing pools, collapsible settings)" src="docs/assets/console-routes.png" width="92%">
</p>
<p align="center">
  <img alt="Remote access (inbound entries, client YAML and QR export)" src="docs/assets/console-inbound.png" width="92%">
</p>
<p align="center">
  <img alt="Maintenance and sync (node management, own-domain ACME, snapshots)" src="docs/assets/console-maintenance.png" width="92%">
</p>
</details>

---

<a id="quick-start"></a>

## 🚀 Quick Start

### Requirements

| Item | Requirement |
|---|---|
| OpenWrt | 21.02 / 23.05 / 24.10 (CI runs real IPK install tests inside an OpenWrt 23.05.5 x86_64 rootfs) |
| Architectures | `aarch64_cortex-a53` · `aarch64_cortex-a53_neon-vfpv4` (IPQ53xx / selected GL.iNet) · `aarch64_generic` · `x86_64` (no armv7 / mipsel) |
| OpenClash & Mihomo | Required. `/etc/openclash` and `/etc/openclash/core/clash_meta` (`>= v1.19.2`; Trojan inbound requires `v1.19.3`, AnyTLS requires `v1.19.34`) |
| Runtime tools | HomeNet uses `curl` for probes and Nezha. It requires no Python, Node.js, Ruby or bash. Check [OpenClash prerequisites](docs/bootstrap-openclash.md) separately. |

### 1. Download & Install (Recommended)

To add Tailscale management, install the matching component under Inbound. For upgrades with the component already installed, pass `--with-access`. Installation leaves exit node advertising unchanged.

Download the prebuilt IPKs (with `sha256sums`) for your architecture from [GitHub Releases](https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest), copy them to your router and [verify each package](docs/getting-started.md) before installation. This example uses `aarch64_cortex-a53`.

<!-- release:install -->

```sh
# Check your router architecture first
opkg print-architecture
opkg install ./homenet_4.15.0-1_aarch64_cortex-a53.ipk \
  ./homenet-web_4.15.0-1_all.ipk \
  ./luci-app-homenet_4.15.0-1_all.ipk
```

<!-- /release:install -->

> [!TIP]
> Unsure which architecture package to pick? Use [scripts/install-openwrt.sh](scripts/install-openwrt.sh) to auto-resolve the latest release, detect `opkg print-architecture`, enforce `sha256sums` verification, and install without `--force-*` flags (tries official GitHub raw first, falling back to jsDelivr):
> ```sh
> curl -fsSL --connect-timeout 8 https://raw.githubusercontent.com/nbsean/HomeNetwork-Toolkit/main/scripts/install-openwrt.sh -o install-openwrt.sh \
>   || curl -fsSL --connect-timeout 8 https://fastly.jsdelivr.net/gh/nbsean/HomeNetwork-Toolkit@main/scripts/install-openwrt.sh -o install-openwrt.sh
> sh install-openwrt.sh --dry-run   # preview resolved version, arch, and package URLs
> sh install-openwrt.sh             # install (optional: --version v4.15.0 / --proxy openclash / --no-luci; auto-falls back to local OpenClash)
> ```

Optional [Tailscale exit node management](docs/homenet-web.md#dedicated-access) requires system Tailscale and the matching `homenet-access` package. Installation does not advertise an exit node. If the old WireGuard package is present, keep a separate management connection, back up the device, stop takeover with the previous version and uninstall the old package before upgrading.

- **`homenet`** (required): static Go single binary (CLI + rpcd ubus backend), zero extra IPK dependencies.
- **`homenet-web`** (recommended): standalone full console at `http://<router LAN IP>:8090/` (see [docs/homenet-web.md](docs/homenet-web.md)).
- **`luci-app-homenet`** (optional): embedded full console on LuCI 2, status card + launcher on LuCI 1; clears LuCI caches and reloads `rpcd` automatically.

<details>
<summary>Build IPKs from source (byte-for-byte reproducible with CI)</summary>

Requires Go 1.24+ (see [go.mod](go.mod); official releases build with Go 1.26.11), POSIX `sh`, GNU `tar` (busybox tar fails explicitly), and `gzip`:

```sh
# homenet: arm64 example (for x86_64 use amd64 as the first argument and x86_64 as the package architecture)
sh scripts/build-core.sh arm64 ./homenet-arm64
sh packaging/homenet/build-ipk.sh aarch64_cortex-a53 ./homenet-arm64 ./ipk

# luci-app-homenet and homenet-web (architecture-independent)
sh luci-app-homenet/build-ipk.sh ./ipk
sh homenet-web/build-ipk.sh ./ipk

# Optional Tailscale exit node controls (local revision 0, release revision 1)
sh packaging/homenet-access/build-ipk.sh aarch64_cortex-a53 ./ipk
```

Set `SOURCE_DATE_EPOCH` for reproducible builds (defaults to the latest commit timestamp). Official releases are built offline twice in pinned `golang:1.26.11-bookworm` via `scripts/release-build.sh` and published only when both builds are byte-identical.

</details>

### 2. Adopt or Create

- **Already running OpenClash**: click **Adopt existing configuration** in the console, or run:
  ```sh
  homenet adopt preview                     # read-only migration preview + confirmation code
  homenet adopt apply --confirm "$CONFIRM_CODE"  # set CONFIRM_CODE to the code from preview first
  # Only run homenet adopt restore to undo adoption.
  ```
- **Starting from scratch**: click **Create fresh configuration** in the console, enter a subscription URL, and click **Check & Apply**.

### 3. Everyday Commands

```sh
homenet                 # interactive menu when invoked without arguments
homenet doctor          # read-only diagnostics (memory, ports, DNS, nodes, rules, security)
homenet doctor --env    # environment and core capability probe (JSON)
homenet sync            # compile intent → invariant checks → stage generation g4-…
homenet apply --generation "$GENERATION_ID"  # set GENERATION_ID from sync first
# If a restart is required, add --window only during a maintenance window.
homenet rollback --dry-run  # preview only. Omit --dry-run to perform the rollback.
homenet tidy                # preview only. Use homenet tidy --apply to save, then sync and apply.
```

---

<a id="key-features"></a>

## 🧩 Key Features

| Area | Capabilities |
|---|---|
| **Optional routing** | Disable individual services or download categories to continue to later rules. Layered domain rules follow the traffic exit by default and can use a separate DNS route. Upgrading keeps the existing order. See [routing settings](docs/homenet-web.md#按需启用规则). |
| **Declarative Compiler & Vault** | Zero plaintext secrets in `intent.json` (references `secrets.yaml` only); 3-color DFS invariant checks (I-1..I-5) and C1–C10 rule ordering; `.cfg.lock` + `base_revision` optimistic concurrency; stale-generation guard (`E_STALE`); Reality nodes default to `X25519MLKEM768` (configurable per node), and alpha/Smart cores without standard version numbers are verified via in-memory config probes |
| **Transactional Apply & Rollback** | Allowlisted snapshots (with `.sha256`), pending markers, and health probes; hot-reload via core controller without restarting OpenClash or dnsmasq for routine edits; clear exit codes (`0` ok, `1` preflight/error, `2` rolled back, `3` rollback failed) |
| **Subscription Status & Failover** | Live node counts, update timestamps, traffic/expiry warnings, and per-subscription manual hot-refresh; relay failover across subscriptions; direct fallback for core rule-set/geo downloads when all proxies are down |
| **Rule Sets & Geo/Model Updates** | Custom rule sets with add, batch import, disable, and ordering (private URLs stored in vault); weekly hot updates for GeoIP/GeoSite and Smart-core LightGBM models without restart |
| **Isolated Inbound Listeners** | `local` and `public` (encrypted-only) listeners with per-listener `sub-rules` and 3-stage LAN/router isolation; `inbound rotate` & `export` (never exports server private keys) |
| **Nezha V2 & Unified VPS Node Management** | Read-only PAT limited to 4 closed MCP tools and a server allowlist; a separate one-time PAT for management tasks; unified management for Docker-hosted nodes (one container per node, shared port (default 443) with read-only SNI routing, adopt/edit/restore, rolling core upgrades), host nodes as systemd services (all six protocols, no Docker), and existing third-party node discovery (`homenet vps discover`) — see [docs/vps-nodes.md](docs/vps-nodes.md) |
| **Consoles & Diagnostics** | `homenet-web` (standalone LAN console, ZH/EN), `luci-app-homenet` (LuCI 1/2), optional `homenet-serve` (REST+SSE binary in Release assets); `homenet doctor` diagnostics and Smart/DNS drift detection |

> See [CHANGELOG.md](CHANGELOG.md) for full release history and known issues.

---

<a id="architecture"></a>

## 🏗️ Architecture

```mermaid
flowchart TD
    UI1["Browser · homenet-web<br/>Dedicated uhttpd (LAN :8090)"] --> UBUS
    UI2["Browser · LuCI 1 / LuCI 2<br/>luci-app-homenet"] --> UBUS
    UBUS["/ubus → rpcd<br/>ACL: read / diag / admin"] --> BIN
    SSH["SSH Terminal"] --> BIN["/usr/bin/homenet<br/>Static Go Binary (CLI + rpcd)"]

    BIN --> ETC["/etc/homenet/<br/>intent.json + secrets.yaml<br/>→ Compiler → Generation g4-…"]
    BIN --> ADOPT["Unmanaged Mode<br/>Preview / Adopt / Create"]
    BIN --> NEZHA["Nezha V2 Panel<br/>Read-only Sync / VPS Deploy"]

    ETC --> TXN["Transaction Engine<br/>Snapshot → Stop/Hot-Reload → Publish → Probe → Commit / Rollback"]
    ADOPT --> TXN
    TXN --> OC["OpenClash + Mihomo Core (clash_meta)"]
```

| Component | Description |
|---|---|
| `homenet` | `CGO_ENABLED=0` static single binary at `/usr/bin/homenet`; also runs as the rpcd ubus backend when invoked via `/usr/libexec/rpcd/homenet` |
| `homenet-web` | Standalone offline SPA served by a LAN-only `uhttpd` over same-origin `/ubus`, independent of LuCI (see [docs/homenet-web.md](docs/homenet-web.md)) |
| `luci-app-homenet` | Dual LuCI 1 (Lua) / LuCI 2 (JS) shell; embeds the full console on LuCI 2 and provides a status card + launcher on LuCI 1 |
| Interface Contract | Contract 4: unified JSON `envelope` (`code` / `detail_code`) across ubus and CLI; see [contracts/](contracts/README.md). `homenet-web` requires `homenet (>= 4.0.0)`, `luci-app-homenet` requires `homenet (>= 4.0.0)` |
| Managed Detection | Determined by `/etc/homenet/intent.json` (overridable via `HOMENET_ETC`): absent means unmanaged (`sync` / `apply` refuse to write; console offers Adopt or Create) |

<details>
<summary>View rpcd ACL groups and repository layout</summary>

#### rpcd ACL Groups (`luci-app-homenet` / `homenet-web`)

| ACL Group | Permissions |
|---|---|
| `luci-app-homenet` / `homenet-web` | Read-only: status, audit, snapshots, task status, intent & credential metadata, Nezha status, `homenet_web` port (`homenet-web` also includes `session.access` / `session.destroy`) |
| `*-diag` | Probes, Nezha pulls, data refreshes and subscription updates |
| `*-admin` | sync / apply / rollback tasks, intent & credential writes, inbound rotate/export, Nezha import, VPS node management |

#### Repository Layout & Boundaries

| Path | Contents |
|---|---|
| [cmd/](cmd) | Entry points for the core, standalone server and optional access component |
| [internal/](internal) | `surface`, `txn`, `policy`, `compiler`, `intent`, `vault`, `inbound`, `nezha`, `runtime`, `task`, `platform`, `redact`, `serve` |
| [contracts/](contracts/README.md) | Contract 4 JSON schemas, ubus method catalog, and ACL definitions |
| [homenet-web/](homenet-web/NOTICE.md) | Standalone offline console, packaging, and UI tests |
| [luci-app-homenet/](luci-app-homenet/README.md) | LuCI 1 / LuCI 2 shell and packaging |
| [packaging/homenet](packaging/homenet) | `homenet` IPK Makefile, `build-ipk.sh`, and `keep.d` |
| [openclash/](openclash/README.md) | v4 skeleton `HomeNet-v4.skeleton.yaml` |
| [backup/](backup/README.md) | Snapshot and rollback specification |
| [security/](security/README.md) | VPS-side TLS certificate utilities |
| [vps/](vps) | Run on the VPS only: `node-manager.sh` (manages every node on the VPS: Docker, host, third party; see [docs/vps-nodes.md](docs/vps-nodes.md)), `discover-nodes.sh` (discover existing nodes), and `acme-renew.sh` (certificate renewal, see [docs/acme-renew.md](docs/acme-renew.md)) |
| [scripts/](scripts/README.md) | Release build, CI gates, and rootfs smoke scripts |
| [tests/](tests) | Repository tests. See [homenet-web/tests](homenet-web/tests) for Web unit and browser tests. |
| [docs/](docs/index.md) | Roadmap, guides, and troubleshooting |

> Boundary: READMEs and `docs/` are never packaged into any IPK; only files listed in each package's Makefile are installed on the router.

</details>

---

<a id="upgrading"></a>

## 🔄 Upgrading

> [!WARNING]
> For [standalone backups and offline upgrades](docs/getting-started.md#独立备份和离线续装), use `--backup-only` or `--offline`. Keep the original resume digest separately. Run `--check-only` for local checks and add `--check-network` for a one-time DNS and HTTPS check.
>
> Use the [protected upgrade](docs/getting-started.md#受保护升级) to check space and keep a recovery copy. With `opkg install`, upgrade all installed components together and **never** use `--force-*` flags.

- With the weak network preset, fast recovery now takes effect for high-quality IP and AI groups that already opted in. Other groups stay off. Existing fallback and reject settings are preserved.

- **sysupgrade persistence**: `homenet` installs `/lib/upgrade/keep.d/homenet` to include `/etc/homenet/` when upgrading firmware with settings preserved.
- Back up the intent and credentials. Upgrade any installed access package together with the core and console, then sync and review the preview. See [protected upgrades](docs/getting-started.md#受保护升级).
- The installer stops on a downgrade or a matching package version with different files. It verifies installed files and LuCI links after installation. For manual installs, an “up to date” message from `opkg` alone cannot confirm that an earlier candidate was replaced.
- **Rollback**: run `homenet rollback [snapshot-file]` to restore atomically. If a previous `apply` left a `pending` marker (`tx-state.json`), roll back before applying again.

---

<a id="security-and-backups"></a>

## 🛡️ Security and Backups

| Topic | Practice |
|---|---|
| Snapshots & Rollback | Stored under `/root/openclash_backups/openclash-backup-<time>-<pid>-<8hex>.tar.gz` (`.sha256`, mode `0600`, keeps 2 by default), never in `/tmp`; automatic rollback on error or `SIGINT/SIGTERM` |
| Credentials & Redaction | `/etc/homenet`, `sec_providers`, and Nezha cache are `0700`; credential files `0600` written atomically with symlink rejection. Secrets are never passed via CLI arguments; read/CLI outputs are redaction-checked |
| Network Boundaries | `public` inbound requires encrypted protocols with 3-stage isolation; `homenet doctor` checks management API bind/secret strength; the optional access package manages Tailscale exit forwarding after confirmation (VPS node management only manages port rules tagged `homenet:`) |
| Repository Hygiene | Real IPs, UUIDs, private keys, subscription URLs, passwords, and PATs are prohibited. Review the diff manually in addition to the checks in [.gitignore](.gitignore) and [validate.yml](.github/workflows/validate.yml). See [SECURITY.md](SECURITY.md) |

---

## 🤝 Contributing

- `main` is the reviewed trunk and `dev` is the development branch. Open pull requests against `dev`; do not push directly to `main` or `dev`.
- Keep text files UTF-8 (no BOM) with LF line endings and ensure all CI checks pass.
- See [CHANGELOG.md](CHANGELOG.md) for release notes and known issues, and [docs/ROADMAP.md](docs/ROADMAP.md) for history and out-of-scope notes.

---

## 📄 License & Third-Party Notices

- Licensed under **GPL-3.0-or-later** — see [LICENSE](LICENSE).
- The prebuilt `homenet` binary statically links the Go standard library (BSD-3-Clause) and `go.yaml.in/yaml/v3` (MIT AND Apache-2.0); full license and notice texts are provided in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (installed to `/usr/share/doc/homenet/` by `homenet` and attached to every Release). See [homenet-web/NOTICE.md](homenet-web/NOTICE.md) for `homenet-web` licensing notes.

## 🙏 Acknowledgements

This project builds on or integrates with the following open-source projects (listed in gratitude; no endorsement or affiliation is implied):

- **Runtime & Ecosystem**: [OpenWrt](https://openwrt.org/) (rpcd / ubus), [LuCI](https://github.com/openwrt/luci), [OpenClash](https://github.com/vernesong/OpenClash), [Mihomo](https://github.com/MetaCubeX/mihomo), [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat), [Nezha](https://github.com/nezhahq/nezha), [Xray-core](https://github.com/XTLS/Xray-core), [Go](https://go.dev/), [go-yaml](https://github.com/yaml/go-yaml), [GNU Bash](https://www.gnu.org/software/bash/), [curl](https://curl.se/).
- **Design Inspiration**: Thanks to [@hamster1963](https://github.com/hamster1963)'s [nezha-dash](https://github.com/hamster1963/nezha-dash) for inspiring the minimalist card dashboard aesthetic; the frontend is independently implemented in plain CSS and vanilla JavaScript with no reused upstream code or assets.
