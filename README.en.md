# HomeNetwork-Toolkit

[简体中文](README.md) | [English](README.en.md)

HomeNetwork-Toolkit is a declarative operations toolkit for OpenClash (Mihomo core) on OpenWrt home routers. You describe the policy you want. `homenet` compiles it into a configuration and publishes it to the router as a transaction, with a snapshot, a connectivity probe and automatic rollback. It is meant for people who maintain their own OpenWrt router and run OpenClash on a low-memory device. It is **not** a proxy core, a subscription service or a general firewall manager. It does not replace OpenClash or Mihomo, and it never changes firewall rules.

## Contents

- [Architecture](#architecture)
- [Feature matrix](#feature-matrix)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Upgrade guide](#upgrade-guide)
- [Safety and backup](#safety-and-backup)
- [Repository layout and boundaries](#repository-layout-and-boundaries)
- [Branch and contribution conventions](#branch-and-contribution-conventions)
- [License](#license)
- [Acknowledgements](#acknowledgements)

## Architecture

```text
 Browser (LuCI)
   │  LuCI 2 (23.05+): client-side JS views (htdocs/)
   │  LuCI 1 (21.02 based): Lua controller + .htm pages (root/usr/lib/lua/)
   ▼
 /ubus ──► rpcd ──► /usr/libexec/rpcd/homenet ──(symlink)──┐
                     ACL: read / diag / admin groups        │
                                                            ▼
 SSH shell ───────────────────────────────────────►  /usr/bin/homenet
                                                    (Go static binary: CLI + rpcd backend)
                                                            │
               ┌────────────────────────────────────────────┼──────────────────────┐
               ▼                                            ▼                      ▼
   unmanaged: preview / adopt / create      /etc/homenet/              Nezha V2 panel
                                            intent.json + secrets.yaml (read-only pull /
                                                   → compiler → staged gen.    one-click deploy)
               └──────────────┬─────────────────────────────┘
                              ▼
     Transaction engine: snapshot → stop → publish → start → probe → commit / auto-rollback
                              ▼
                 OpenClash + Mihomo core (clash_meta)
```

| Component | Description |
|---|---|
| `homenet` (IPK `homenet`) | A single Go binary, statically linked with `CGO_ENABLED=0`, installed as `/usr/bin/homenet`. The same file is both the CLI and the rpcd backend: it switches to rpcd mode when invoked through the `/usr/libexec/rpcd/homenet` symlink. |
| rpcd ubus plugin | Object `homenet`. Read methods include `status`, `snapshots`, `intent_get`, `secret_list`, `audit_v4`, `render_report` and `nezha_status`. Write methods are either asynchronous `task_start_*` tasks or locked configuration writes. rpcd ACLs control access. |
| `luci-app-homenet` | Two shells, one for LuCI 1 and one for LuCI 2. If `rpc.js` is present, the system is treated as LuCI 2 and the JS views render the pages. Otherwise the Lua controller registers the same pages. Both shells call the same ubus methods under the same ACL. From 1.0.0-20 on (1.0.0-22 in the v1.4.0 release) it only contains the status card, the security audit & snapshots page and a launcher for `homenet-web`. |
| `homenet-web` (since v1.3.0, recommended) | The standalone full console: a dedicated uhttpd instance bound only to LAN addresses (port 8090 by default) serving an offline single-page app that calls rpcd through same-origin `/ubus`. It does not depend on LuCI. See [docs/homenet-web.md](docs/homenet-web.md). |
| Interface contract | Contract 3 (v2.0.0): every ubus reply and CLI JSON document carries `envelope` (`code` / `detail_code`), states are ASCII codes and failures carry machine codes only; see [contracts/](contracts/README.md). The three packages upgrade together (the frontends depend on `homenet (>= 2.1.0)`). |
| Managed or not | Decided by `/etc/homenet/intent.json` (directory overridable with `HOMENET_ETC`). **Absent**: unmanaged; sync / apply refuse without writing anything, and the console offers "Adopt existing configuration" and "Create configuration". **Present and valid**: the intent compiler. **Present but invalid**: sync / apply refuse. |

## Feature matrix

This table lists only features merged into `dev`. "Since" is the first `homenet` package release that includes the feature.

| Feature | Description | Status / since |
|---|---|---|
| Command entry point | `sync` / `apply` / `doctor` / `rollback` / `adopt` / `backup` / `refresh`. `sync` / `apply` / `rollback` support a `--dry-run` preview; `doctor` is read-only (network and security checks included, `--offline` skips the internet check); with no arguments an interactive menu opens | Shipped · 2.0.0-1 |
| Transactional apply with auto-rollback | `apply` runs these steps in order: lock → preflight → whitelisted snapshot (with `.sha256`) → pending marker → stop and clear cache → atomic publish → start → probe. Any failure or signal restores the snapshot. Exit codes: 0 success / 1 error (including preflight failure) / 2 failed and rolled back / 3 rollback failed | Shipped · 1.0.0-4 |
| Explicit rollback | `homenet rollback [snapshot]` checks manifest integrity, then restores atomically. If an explicitly named snapshot is missing or fails verification, the command reports an error and never silently uses a different snapshot | Shipped · 1.0.0-4 |
| v4 intent and credential vault | `intent.json` holds no plaintext credentials, only references into the `secrets.yaml` vault. Writes take `.cfg.lock` and use optimistic concurrency on `base_revision` | Shipped · 1.0.0-5 |
| v4 intent compilation | Invariants I-1..I-5 are checked with a three-colour DFS: acyclic, frontends never reach themselves, relay dialer constraints, sensitive group isolation, and re-read consistency. The C1–C10 rule order is also checked. Output goes to a staged generation `g4-…`. `apply --generation <id>` publishes only the bound generation and returns `E_STALE` if the intent or vault digests have changed | Shipped · 1.0.0-6 |
| `audit_v4` / `render_report` | Read-only v4 audit and render report, shown in LuCI (config drift, intent drift, whether the generation can be applied) | Shipped · 1.0.0-6 |
| Inbound (return-home) isolation | Listeners are either `local` (loopback or tunnel address) or `public` (bound only to `0.0.0.0` / `::`, encrypted protocols only). Each listener routes only through its own `sub-rules`, which begin with a three-tier isolation prefix: router and loopback addresses are rejected, `lan_allow` goes direct, and other private ranges are rejected. The tool never touches the firewall, so you must open WAN ports yourself | Shipped · 1.0.0-7 |
| Inbound credential rotation and export | `homenet inbound rotate` / `inbound export`, with export formats `uri` / `clash-node` / `clash-portable` / `json`. Exports never contain server private keys | Shipped · 1.0.0-7 |
| Nezha V2 read-only sync | Uses a read-only PAT against the panel's MCP endpoint. Calls are limited to a closed set of tools: `meta.whoami`, `server.list`, `server.get` and `fs.read`. Servers must be on the `vps_whitelist` (up to 16), and the panel must use HTTPS. An over-scoped token only produces a warning. Pull results go to an LKG cache. Importing is a manual step (`homenet nezha import`) and never triggers sync or apply | Shipped · 1.0.0-8 |
| One-click VPS deploy | `homenet vps deploy`. The one-time deploy PAT is read from stdin only and must be scoped to the target server. The deploy script is pushed through Nezha, installs a pinned, SHA256-checked Xray, creates a VLESS-Reality or Hysteria2 node (`--protocol`; Hysteria2 uses a self-signed certificate made on the VPS for a random neutral host name, verified by its fingerprint; the firewall is only checked, never changed), and the result is pulled back over the read-only path. `homenet nezha export` prints the Hysteria2 share link. The script never runs on the router | Shipped · 1.0.0-9 (Hysteria2: 1.0.0-17) |
| VPS node cleanup | Run on the VPS by hand: `deploy-node.sh --remove vless-reality|hysteria2 [--vps-id ID]` removes one protocol's unit, config, credentials and node and rebuilds the export from the remaining nodes (deleting it on the last node), or `--uninstall` removes every managed file (directories only when empty). Idempotent, never touches the firewall, and never runs concurrently with a router-triggered deploy | Shipped · 1.0.0-18 |
| Smart rewrite tolerance | When OpenClash Smart is enabled, it rewrites rendered `url-test` / `load-balance` groups to `smart`. The v4 runtime drift check tolerates exactly this rewrite and nothing else (PR #14) | Shipped · 1.0.0-12 |
| DNS follows landing groups | The compiler derives `nameserver-policy` in rule order, adding `#<landing group>` to the remote DoH servers so DNS uses the same exit as the traffic. It emits `respect-rules: false`, and domestic and direct-first targets use domestic DoH. The runtime DNS section is included in the drift check (PR #16) | Shipped · 1.0.0-13 |
| LuCI 1 / LuCI 2 support | JS views on LuCI 2; a Lua controller with `.htm` pages on LuCI 1. v1.2.0 menu pages: runtime overview, security audit & snapshots, HomeNet console | Shipped (luci-app-homenet 1.0.0-18) |
| Standalone console `homenet-web` | The full console moves out of LuCI into its own package: a LAN-only dedicated uhttpd (port set in `/etc/config/homenet_web`, default 8090) with its own rpcd ACL, independent of LuCI | Shipped (homenet-web 1.0.0-2; 1.0.0-6 in v1.4.2) |
| Console in LuCI | LuCI 2: Services -> HomeNet shows the full homenet-web console (same login session, no port jump); LuCI 1: one status card with the standalone console switch, port and an Open console button | Released (v1.5.0, luci-app-homenet 1.0.0-23) |
| Adopt an existing configuration, hot reload (v1.6.0) | Read-only preview of the proxy plugin configuration the router runs, item by item (subscriptions, rule sets, rules, groups, self-hosted nodes behind a front-end dialer); after confirmation a backup, then migration to v4 that undoes itself on failure, with a one-step restore. Afterwards, changes to subscriptions, nodes, groups or rules reload through the core controller without restarting the proxy plugin or dnsmasq; changes that need a restart require a maintenance-window confirmation | Released (v1.6.0, homenet 1.0.0-35) |
| Console configuration parity (v1.4.0) | `homenet-web` adds general settings (IPv6 switch, geodata loading, process matching, default probe interval, rule profile), remote-access LAN ranges and access point add / edit / delete (certificate, public endpoint and inbound credential are write-only), node panel settings (panel address and read-only token write-only, server allowlist) and a credential list (unreferenced credentials can be deleted); no backend change | Shipped (homenet-web 1.0.0-4) |
| Chinese / English interface (v1.4.0) | Topbar selector 中文 / English, default from the browser language, nothing stored; user data and technical fields stay as is | Shipped (homenet-web 1.0.0-4) |
| Out-of-the-box adopt and create (v2.0.0) | Ordinary OpenClash setups (one subscription, PROXY / Auto / Fallback or ACL4SSR groups, no self-hosted nodes) adopt without false blockers: the stock `router_self_proxy` is kept (signed off item by item), `enable_redirect_dns` is set to 2, IPv6 follows the router, community groups map by meaning, LAN / China DIRECT rules count as built in, and configs with expanded nodes use the plugin's subscription of the same name. Without any configuration, enter a subscription link in the console to create one | Shipped · 2.0.0-1 |
| Geo data and model updates (v2.0.0) | Weekly (on by default) GeoIP / GeoSite update through the core controller, plus the LightGBM model on a Smart core with `general.smart_lightgbm`; the core does not restart and the network stays up, a failure keeps the files and is not retried in a loop; "Update now" in the console | Shipped · 2.0.0-1 |
| Rule sets and failover (v2.1.0) | A "Custom rule sets" card with add, batch import, disable and placement (after the China direct rules); public links are stored as is, private ones in the credential store; `homenet tidy` previews and removes the duplicates an adoption brought in. Relay nodes default to "Auto · standard front", which switches subscriptions when one fails; downloads the core makes itself (rule sets, geo data, model) go direct when every proxy is down, so a cold start no longer leaves empty rule sets | Shipped · 2.1.0-1 |
| Standalone `homenet-serve` (v1.4.0, optional) | Runs without uhttpd / rpcd: REST + SSE + one in-memory token, loopback by default, forwards to `homenet __rpcd call`; not in any IPK, published as Release assets | Shipped (Release assets) || Read-only checks and helper scripts | `homenet doctor` checks memory/OOM, fw3/fw4 WAN port boundaries, Fake-IP/DNS and more. `homenet backup` / `audit` / `diag` run the bundled bash scripts | Shipped · 1.0.0-4 |
| Environment check | `homenet doctor --env` (with core `-t` capability probes, skipped below 48 MiB of available memory) and the end of every `sync` run a read-only check of OpenClash, the core version and capabilities, dependencies, firewall, space and memory, cached in `/tmp/homenet/envcheck.json`. `status` only reads that cache and returns it as `env`; the LuCI overview shows a runtime environment card | Shipped · 1.0.0-15 |

## Requirements

| Item | Requirement |
|---|---|
| OpenWrt | The package definitions target 21.02, 23.05 and 24.10. CI installs the packages for real in an OpenWrt 23.05.5 x86_64 rootfs |
| Architectures (`homenet`) | `aarch64_cortex-a53`, `aarch64_cortex-a53_neon-vfpv4` (OpenWrt 23.05 IPQ53xx devices, e.g. some GL.iNet models), `aarch64_generic`, `x86_64` (built by CI). No armv7 or mipsel builds |
| Architecture (`luci-app-homenet`) | `all` |
| IPK dependencies | `homenet`: none (no bash); `luci-app-homenet`: `luci-base`, `rpcd`, `homenet (>= 2.1.0)`; `homenet-web`: `uhttpd`, `uhttpd-mod-ubus`, `rpcd`, `homenet (>= 2.1.0)` |
| OpenClash | Required. Default path `/etc/openclash`, service script `/etc/init.d/openclash` |
| Mihomo (Meta) core | Required. Default path `/etc/openclash/core/clash_meta`. Minimum version v1.19.2; some protocols need newer cores (for example, AnyTLS needs v1.19.34 and a Trojan inbound needs v1.19.3). `sync` refuses to compile if the core is too old |
| curl | Used by the probe and by Nezha calls. It is not in the IPK `Depends` list, so it must already be installed on the system |
| **Not** needed on the router | Python, Node.js, Ruby |
| Building | Go 1.24 (see [go.mod](go.mod)), POSIX `sh`, `tar`, `gzip` |

## Quick start

### 1. Build the IPKs

Prebuilt IPKs for each stable release (with `sha256sums`) are available on [GitHub Releases](https://github.com/nbsean/HomeNetwork-Toolkit/releases/latest); if you download them, skip to step 2. To build them yourself, use these commands, which match the CI build:

```sh
# homenet, arm64 example (for x86_64 use GOARCH=amd64 GOAMD64=v1)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
  -ldflags="-s -w" -o ./homenet-arm64 ./cmd/homenet
sh packaging/homenet/build-ipk.sh aarch64_cortex-a53 ./homenet-arm64 ./ipk

# luci-app-homenet and homenet-web (architecture independent)
sh luci-app-homenet/build-ipk.sh ./ipk
sh homenet-web/build-ipk.sh ./ipk
```

Building the IPKs requires GNU tar (busybox tar fails with an explicit error). Set `SOURCE_DATE_EPOCH` for reproducible builds (it defaults to the last commit time). Releases are built by `scripts/release-build.sh` offline in the pinned `golang:1.24.13-bookworm` image (`.github/workflows/release.yml`; a draft release is created only when two builds are byte-identical); rebuilding any release with the same script reproduces its assets byte for byte.

### 2. Install

Copy the downloaded IPKs (or, if you built them yourself, the files from `./ipk`) to the router. For the current release, v2.1.0, install the backend, the standalone console and the LuCI status card together (recommended):

```sh
opkg install ./homenet_2.1.3-1_aarch64_cortex-a53.ipk \
  ./homenet-web_2.1.3-1_all.ipk \
  ./luci-app-homenet_2.1.3-1_all.ipk
```

Pick `homenet_2.1.3-1_<arch>.ipk` for your router (`aarch64_cortex-a53` / `aarch64_cortex-a53_neon-vfpv4` / `aarch64_generic` / `x86_64`; check `opkg print-architecture` on the router). After installation, `luci-app-homenet` clears the LuCI caches and reloads rpcd.

- `homenet`: the backend (required).
- `homenet-web`: the full console (recommended). Open `http://<router LAN address>:8090/` in a browser; see [docs/homenet-web.md](docs/homenet-web.md) for the port and the on/off switch.
- `luci-app-homenet`: the LuCI status card and the "打开 HomeNet 控制台" launcher (optional). Without `homenet-web` it shows only the basic status and an install hint.

### 3. First commands

```sh
homenet help            # all commands
homenet doctor          # read-only health check (memory, ports, DNS, nodes, rule sets, data updates, network, security)
homenet doctor --env    # read-only environment check (JSON output), also refreshes the LuCI environment card
```

**Already using OpenClash**: click "Adopt existing configuration" in the console, or:

```sh
homenet adopt preview                      # read-only preview of how every item migrates (with the confirm code)
homenet adopt apply --confirm <code>       # back up, then adopt; a failure restores automatically
homenet adopt restore                      # restore the pre-adoption configuration when needed
```

**No configuration yet**: click "Create configuration" in the console, enter a subscription link, then "Check and apply". Day to day:

```sh
homenet intent validate              # validate the intent
homenet sync                         # compile → invariant checks → staged generation g4-…
homenet apply                        # publish the staged generation (hot reload when only subscriptions / nodes / groups / rules change)
```

### 4. LuCI entry

Go to **Services → HomeNet** (path `admin/services/homenet`). In v1.3.0 (`luci-app-homenet` 1.0.0-20 on) it contains the runtime overview (status card with the "打开 HomeNet 控制台" launcher) and security audit & snapshots; the full console is `homenet-web` (ACL groups `homenet-web` / `-diag` / `-admin` with the same method split plus `session.access` / `session.destroy`); v1.2.0 and earlier also have the HomeNet console inside LuCI. Which pages and actions an account can use depends on the rpcd ACL groups granted to it:

| ACL group | Grants |
|---|---|
| `luci-app-homenet` | Read only: status, audit, snapshots, task status, intent and credential metadata, Nezha status; from 1.0.0-20 on it can also read the `homenet_web` UCI config (launcher port) |
| `luci-app-homenet-diag` | Start probe tasks and Nezha pull tasks |
| `luci-app-homenet-admin` | sync / apply / rollback tasks, intent and credential writes, inbound rotation and export, Nezha import, VPS deploy |

## Upgrade guide

- **Package upgrade**: install the new IPK with `opkg install`. No `--force-*` flag is needed, and you should not use one. If dependency resolution or verification fails, find out why before going further.
- **sysupgrade**: `homenet` installs `/lib/upgrade/keep.d/homenet`, so `/etc/homenet/` (v4 intent, vault and Nezha cache) is kept across sysupgrade.
- **From v1.x to v2.0.0**: on a router already managed by this tool, install the three new IPKs; intent and vault formats are unchanged. The v1.x v3 template flow, `init` / `export` / `pull-vps` / `intent import-v3` and the `diag` / `audit` commands are removed (use `homenet doctor` and `homenet backup`). An unmanaged router offers "Adopt existing configuration" or "Create configuration" in the console after the upgrade.
- **Rolling back the config**: run `homenet rollback` to restore the latest snapshot, or `homenet rollback <snapshot file name>` to pick one. If the last apply left an unfinished transaction (`pending` / `tx-state.json`), you must run rollback before you can apply again.

## Safety and backup

| Topic | Practice |
|---|---|
| Snapshot location | `/root/openclash_backups/openclash-backup-<time>-<pid>-<8hex>.tar.gz`, with a `.sha256` file, mode 600. Two snapshots are kept by default (`KEEP_SNAPSHOTS`). Snapshots contain only whitelisted managed files and are never written to `/tmp` |
| Automatic rollback | A failure in any apply phase, a failed probe, or SIGINT/SIGTERM restores the snapshot and reloads services |
| Credential permissions | Config directories (`/etc/homenet`, `sec_providers`, the Nezha cache) are `0700` and credential files are `0600`. All are written atomically, and symlinks are refused |
| No secrets on the command line | Command-line arguments show up in the process list and shell history, so never pass secrets that way. Write credentials through the LuCI console: `secret_set` parameters reach the backend on rpcd stdin. `homenet vps deploy` reads the deploy PAT from stdin only. Nezha calls pass the token to curl through a stdin config (`-K -`) |
| Output redaction | Read-method and CLI output must pass a redaction guard; output that fails the guard is not printed. `secret list` shows metadata only |
| Narrow listeners | `public` inbound listeners accept encrypted protocols only and pass the three-stage isolation; `homenet doctor` checks the controller API for wildcard binds and the secret strength |
| Firewall | The tool never changes the firewall. Open any WAN ports you need yourself |
| Repository rules | Never commit real public IPs, UUIDs, REALITY keys or ShortIDs, subscription links, panel passwords, personal domains or GitHub PATs. Templates use `<INPUT_...>` placeholders throughout, and both [.gitignore](.gitignore) and [validate.yml](.github/workflows/validate.yml) block such files. See [SECURITY.md](SECURITY.md) |

## Repository layout and boundaries

| Path | Contents |
|---|---|
| [cmd/homenet](cmd/homenet) | Binary entry point |
| [internal/](internal) | `surface` (CLI and rpcd dispatch, output discipline), `txn` (transaction engine), `policy` (snapshot and restore, bounded YAML entry), `compiler` (v4 compiler), `intent`, `vault`, `inbound`, `nezha`, `runtime` (probe and audit), `task`, `platform`, `redact` |
| [packaging/homenet](packaging/homenet) | `homenet` IPK Makefile, `build-ipk.sh` and `keep.d` |
| [luci-app-homenet/](luci-app-homenet/README.md) | LuCI app (JS views, Lua controller, ACL, menu) |
| [openclash/](openclash/README.md) | The v4 skeleton `HomeNet-v4.skeleton.yaml` |
| [backup/](backup/README.md) | Snapshot and rollback conventions (run by `homenet backup` / `rollback`) |
| [security/](security/README.md) | VPS-side TLS certificate tool |
| [vps/](vps) | `deploy-node.sh`, which runs only on the VPS. Export format: [docs/nezha-export.md](docs/nezha-export.md) |
| [scripts/](scripts/README.md) | CI gates and rootfs smoke scripts |
| [tests/](tests) | Python, JS and UI tests |
| [docs/](docs/ROADMAP.md) | Roadmap, format specs, historical records of fixed issues (known issues of the current release are in [CHANGELOG.md](CHANGELOG.md)) |

Boundary: the READMEs and `docs/` are never packaged into any IPK. Only the files listed in the Makefiles are installed on the router.

## Branch and contribution conventions

- `main` is the reviewed mainline and `dev` is the development branch. Send every change as a PR to `dev`; do not push directly to `main` or `dev`.
- Make sure CI is green before merging (Go tests, Python/JS tests, the OpenWrt rootfs install test and the secret scans).
- Text files are UTF-8 without BOM, with LF line endings.
- See [CHANGELOG.md](CHANGELOG.md) for the history and the known issues of the current release (v1.5.0), and [docs/ROADMAP.md](docs/ROADMAP.md) for the roadmap.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).

## Acknowledgements

This project depends on or integrates with the open-source projects below. They are listed only to give thanks. This does not mean any of them endorses this project or has a partnership with it.

**Runtime dependencies and integrations**

- [OpenWrt](https://openwrt.org/): the target system, plus [rpcd](https://github.com/openwrt/rpcd) and ubus.
- [LuCI](https://github.com/openwrt/luci): the web interface framework.
- [OpenClash](https://github.com/vernesong/OpenClash): the proxy client being managed.
- [Mihomo (Clash.Meta)](https://github.com/MetaCubeX/mihomo): the proxy core.
- [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat): the source of the v4 rule sets.
- [Nezha Monitoring](https://github.com/nezhahq/nezha): the panel used for read-only VPS sync and one-click deploy (V2 MCP endpoint).
- [Xray-core](https://github.com/XTLS/Xray-core): the server that one-click deploy installs on the VPS.
- [Go](https://go.dev/) and [go-yaml](https://github.com/yaml/go-yaml) (`go.yaml.in/yaml/v3`): the implementation language and the only external module of `homenet`.
- [GNU Bash](https://www.gnu.org/software/bash/) and [curl](https://curl.se/): VPS-side scripts and network calls (bash is not needed on the router).

**Design inspiration**

- Thanks to [@hamster1963](https://github.com/hamster1963) for [nezha-dash](https://github.com/hamster1963/nezha-dash), the visual inspiration for the minimal card dashboard in luci-app-homenet. luci-app-homenet is an independent implementation in pure CSS and native JavaScript; it does not reuse any upstream source code or assets.
