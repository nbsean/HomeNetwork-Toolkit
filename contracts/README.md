<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# contracts/: the client-facing contract (single source of truth)

This directory is the one place the clients (`luci-app-homenet`, `homenet-web`) and the `homenet` backend agree on. It holds data only: no code here is linked into the router binary or shipped in any IPK. The tests in each package read these files. Apart from its own files, a client package may read nothing outside `contracts/`.

| File | What it pins |
|---|---|
| `status.schema.json` | `status` reply: envelope, runtime / memory / oom / tx blocks (every `state` an ASCII code), `contract` 4, `contract_max` 4, `capabilities` |
| `intent_get.schema.json` | `intent_get` reply: envelope, `secrets_meta`, the static `capabilities` tables plus the feature keys. The intent document itself is validated by the backend and is only typed here. |
| `audit_v4.schema.json` | `audit_v4` reply (`mode`: `v4` / `unmanaged` / `invalid`) and the shared finding shape `{code, severity, path}` |
| `render_report.schema.json` | `render_report` summary fields (`generation_id`, `can_apply`, `findings`, `diff`, hashes) |
| `task_status.schema.json` | `task_status` result (state set, result / warn_codes / attribution). For VPS node listing, optional `list_stage_ms` gives elapsed milliseconds for each started stage in order: preflight, upload and hash check, execution, result retrieval. The last entry is provisional while running. |
| `result.rollback_issue` | Optional on apply, recovery and rollback. `snapshot` indicates a rollback point could not be registered. `cleanup` indicates incomplete transaction marker cleanup. May coexist with `persistence_issue`. A completed operation with a warning keeps its successful exit code. |
| `task_accepted.schema.json` | the immediate `task_start_*` acceptance (`state: queued`) |
| `sub_status` (read) | `subs` lists providers with readable node arrays, including explicit empty arrays. Optional `incomplete` lists only the subscription IDs whose arrays were missing or malformed. Valid rows remain available. With no usable rows or an invalid response, `available` is false and `reason` is `invalid_provider`. A transport failure instead reports `controller_unreachable`. Partial data is for display only. |
| `nezha_status` (read) | During a targeted action, another server's `status` follows the latest inventory. Its cached export has `export_fresh: false`, and `last_pull_at` and `last_ok_at` retain the previous export timestamps. Cached management actions are withheld when the server is unconfirmed and its export is stale. |
| `capabilities.schema.json` | the feature map, including `service_routes` for per-service exits |
| `service_rules` (read ACL) | Without arguments, reports availability, built-in provider timestamps and domain coverage. With `plan: {profile, target, parent, pools, routes}`, previews conflicts and proposed transfers using IDs only. Neither call changes the intent. |
| `envelope.schema.json` | the mandatory result envelope (top-level `envelope` on every rpcd reply and CLI JSON document that carries `ok`): `{v: 1, ok, code: "ok" \| E_*, detail_code?, path?}`. Strict (`additionalProperties: false`), closed code sets; also the `state` code set used inside bodies. |
| `error.schema.json` | the failure reply: `ok:false`, `code`, `envelope`, optional `detail_code`, optional `errors[]{path, code}` |
| `path_groups` (capability) | Optional `front_groups` and `exit_groups` are ordered lists of up to eight groups each. Front candidates are `node:<direct-id>` or `sub:<id>[:region]`. The required fallback is `reject`, `standard` or `direct`. A node's `via.front_group` or a pool's `front_group` selects a single first hop. A pool override replaces the original transport. Exit candidates are pools or subscriptions and require an explicit `fail_closed`. Services and custom rules reference `exit:<id>`. Service previews accept draft exit IDs in `plan.exits`. Auto pools store empty `members` plus `auto` with optional region, mode and excluded node IDs (`exclude`). Only validated member references may appear in `health.paths`. |
| `exit_recovery` (capability) | An exit group can opt in with `fast_recovery: true`. Omission keeps the existing behavior. The optional health key is `exit:<id>`. Manual pins and the configured fallback or refusal remain authoritative. |
| `service_trace` (capability) | A manual `network_review` query of `service:connectivity` or `service:telegram` sends a request through the active proxy to a fixed public target. The other allowed keys are `youtube`, `netflix` and `stream`. No user-provided URLs, drafts or DNS probe flags are accepted. `connect` is the proxy status, `http` the endpoint status (zero if unavailable). `tcp_ms` and `tls_ms` are cumulative. The optional local DNS check is separate. For the two diagnostic targets, only an observed connection can supply `match`. Selection snapshots alone are inconclusive. |
| `recovery_traffic` (capability) | A manual `recovery:` query may also include `health.datagrams` by switched group. `reply` reports a returning UDP flow or, when false, repeated sends without a reply. Optional `v4` and `v6` indicate observed address families. Silent flows and client UDP/443 are excluded. The observation does not initiate traffic or change policy. |
| `network_review` (admin) | On a recovery query, `health.observation_limit` may report `memory`, `table` or `unavailable`. It describes the current sample only. With `recovery_traffic`, the explicit `recovery:` query may include per-group `health.traffic` values `old`, `new` or `both`. The same optional response can include `health.observed_after` with `dns` and `tcp` seconds from an observed switch to the earliest visible bidirectional connection start. This does not measure application success. `sub_cache` reports logical `verified_bytes`, `parked_bytes`, `legacy_bytes`, `other_bytes`, `total_bytes` and `partial` without file or source names. A manual DNS check may identify `observed_member` and `current_member` on an independently verified named exit. That hint does not authorize reconnecting. Missing evidence is inconclusive. No traffic identifiers are returned. Local inspection by default. Empty query reports pool health and, with `media_exits`, redacted streaming group paths and the last detected exit changes in `health.switches` for the applied generation. The optional `sub_status` field `subs[].regions` maps each compiler region code to [online, total] counts from the current provider snapshot. Explicit dns_probe=true accepts a public domain only, sends an A lookup to the running core (use the query prefix `aaaa:` for an explicit AAAA lookup when `dns_aaaa` is advertised) and compares encrypted resolver counters. A cache hit or simultaneous activity may preclude attribution. A snapshot: prefix accepts a validated rollback snapshot basename for a read-only comparison. A domain or IP returns a bounded local prediction (preview), the estimate from the running controller's ordered rules (active), and returning connections (live). Missing data stays unknown. Partial estimates can differ from observed traffic. state (applied, pending, drift, unknown) checks saved inputs and the published file against the last applied manifest. stage (ready, stale, none) checks the pending generation. Neither flag implies that a running connection uses that generation. The health response includes recovery_state and, for applied inputs, a limited summary of retry eligibility and observed rejection times. These values do not prove client connectivity. No controller payloads or destinations returned. |
| `media_unpin` (admin) | Requires confirm=true and one media group. Only removes a stale pin absent from the verified active candidates. Rechecks the controller before and after removal. |
| `dns_reconnect` (admin) | Requires confirm=true. AI and HQ_IP allow closing fallback DoH transports after a verified return to a known landing pool. With `media_exits`, YOUTUBE, NETFLIX and STREAM also allow closing stale DoH transports when their fallback group has switched to another known exit or REJECT. The backend checks the selection twice and limits each operation to four connections. The local media monitor also checks configured streaming fallback groups independently of this RPC. It never automates AI or HQ_IP reconnection. No arbitrary connection IDs, application sessions, persistent changes or global cache flush. |
| `access_manage` (admin) | Optional Tailscale control. Actions are status, inspect, install, diagnose, enable_exit, disable_exit and finish_exit. When absent, a matching official build returns an install revision. Install accepts only action, confirmation and revision. It installs the pinned companion without advertising an exit. Writes require confirm=true and the current revision. Approval is separate from advertisement. Diagnostics use an opaque device selection and return redacted results. |
| `secret_batch` (admin) | Validate 1–64 items in one request. Optional `initial` and `rotate` are mutually exclusive. Enforce the 64 KiB request limit. On recovery failure, stop with `E_RECOVERY_REQUIRED`. |
| `acl-groups.json` | the allowed `homenet` methods in the read / diag / admin groups, per-package group names and package extras (homenet-web: `session` `access` / `destroy` in read; luci: `uci get` on `homenet_web` and `session.access`) |
| `uci-homenet_web.json` | `/etc/config/homenet_web` `main`: `port` (default 8090, 1024–65535, reserved 80 / 443 / 9090) and `enabled` (default 1). The file is not called `config.json` because the repository's sensitive-filename guard refuses that name. |

## Layered routing

The optional `general.layered_rules` boolean defaults to false without changing existing documents. The `layered_rules` capability gates the editor. Custom rules accept `priority` values `force`, `normal` and `extra`. A true `late` flag and a priority cannot be combined. Existing early and late rules map to normal and supplemental respectively. With the original order active, supplemental rules use the late slot, and the other two use the early slot.

The existing read-only `service_rules` inspection plan accepts `layered` and `compare` booleans. Comparison returns position pairs in `moves` for the opposite layout and the requested layout, `dns_changed`, findings and a partial flag. Positions start at one, omit personal domains and use zero for an absent rule. A reordered overlap describes a pair of competing rules. A separate earlier rule may still win.

## Optional access helper

The optional `homenet-access` executable accepts `manage` with up to 1024 bytes of
JSON on stdin. The `tailscale_exit` capability indicates support for this RPC.
The helper checks the current node, advertised routes, forwarding and firewall
plan under a local lock. Exit advertisement is independent of listener drafts,
client profiles and landing-pool policy. The router uses its existing Tailscale
service. No authentication materials are accepted or returned by this API.
An `external` advertisement has no active HomeNet boot guard. The optional
`split` flag distinguishes separate IPv4 and IPv6 uplink zones. `edits` counts
only the forwarding sections in the confirmed plan. Rollback checks the same
zone pair and leaves existing manual forwarding intact. Quality reports use
device-specific `web_retries` and system-wide counter deltas (`tunnel_in`,
`tunnel_out`, `in_drops`, `out_drops`). Missing measurements are omitted.
The `guard` field reports `available`, `armed`, `conflict` or `unsupported`.
While boot protection is armed and the daemon is unavailable, status reports
`waiting`. A successful withdrawal restores the original Tailscale startup.
Startup and publication require two consecutive OpenClash and DNS checks.
Use `action=inspect` to request the additional local-only readiness checks.
The optional `protection` field records a local routing or DNS pause or an
incomplete guard. A confirmed change writes a private recovery intent before
editing startup or forwarding. When `pending` is `cancel` or `withdraw`,
submit `finish_exit` with explicit confirmation and the current revision
to finish withdrawing. A blocked operation requires local review. No
recovery action automatically re-advertises a withdrawn exit.
For one-off diagnostics, select an online entry from `clients` in a fresh
status reply. Send `action=diagnose`, `confirm=true` and that entry's
boot-scoped token as `revision`. Arbitrary network targets are not accepted.
The `quality` reply contains only observations and fixed result codes.
`data_path` reports `direct`, `relay` or `unconfirmed` based on bidirectional
traffic, independent of the discovery response. The diagnostic lock is
separate from the lock for changes and recovery.
Timing values are milliseconds, with -1 for a timeout and -2 for unavailable.
`retry_ms` is present only after two tunnel timeouts and a discovery reply.
`new_relay` and `relay_send_only` describe router-wide relay activity during
the initial two probes, before discovery can change the path.
DNS and DERP deltas cover the router, not a single peer. A missing delta
means unavailable or reset. This action never advertises or withdraws an exit.

While a managed exit is published, a procd shell worker observes local TCP
retransmissions. The local-only `recover` subcommand accepts no network
target. It rechecks the socket after six seconds, allows up to twelve more
seconds for local retransmission backoff, then validates the active peer
under the management lock. The daemon-wide DERP reconnect is reserved
for a single active peer, a single relay and confirmed silent traffic.
Status may include the most recent volatile `recovery` code (`answered`,
`resumed`, `reconnected`, or `unconfirmed`). A successful tunnel retry
does not prove that the original application request completed.

The same worker checks a local TUN receive counter. New traffic permits a
local-only `roam` inspection at most once per 12 seconds. It checks recent
address replacements on up to four active mobile peers. A relayed peer may
receive one discovery ping and one TSMP check per detected change. An
already direct peer is observed passively. Missing or ambiguous counters
cannot confirm direct traffic. Roaming never resets the relay.

Optional status fields `incident` and `roam` hold the latest abnormal
retransmission check and the latest mobile change separately in RAM. Each
contains `at` (Unix seconds), `elapsed_ms` since detection, `before`,
optional `after` (paths at observation time), `action` and `result`.
Incident results use the recovery codes above. Roaming results are
`direct`, `relay` or `unconfirmed`. Successful routine checks preserve
the last incident. Neither entry contains identity or endpoint data.

Run `go test ./cmd/homenet-access` and `sh tests/test-access-boot.sh`. Build with
`sh packaging/homenet-access/build-ipk.sh aarch64_generic /tmp/packages`.

## Schema dialect

The schemas are JSON Schema draft 2020-12, written in a small subset that the test validators implement by hand (no dependency in any language):

- `type`;
- `const` and `enum`;
- `required` and `properties`;
- `additionalProperties`: `true`, or a schema;
- `items`;
- `$ref`, either local (`#/$defs/...`) or to a sibling file (`other.schema.json` or `other.schema.json#/$defs/...`).

Any other keyword in a schema fails the tests, so a schema can never claim more than the tests actually check.

The reply schemas are **permissive for additive fields**: their objects keep `additionalProperties: true`. The envelope schema is the exception: it is fully strict, because it is the closed machine-code surface. They are **strict** on what clients depend on: required keys, types, the task state set, the finding severity set, the error code set, the state code set and `contract: 4`.

## Versioning (contract 4, v4.0.0)

- Every file carries `"x-contract-version": 4`, equal to the backend's `contract` and `contract_max` (`internal/surface/rpcd_ro_contract.go`).
- Contract 4 removes the one-click cleanup method and requires explicit generation IDs for apply.
- Contract 3 was the v2.0.0 production baseline. There is no compatibility shape for earlier development contracts: bodies carry no free-text `error` / `detail` / `reason`, state values are ASCII codes, and the envelope is mandatory.
- An additive change (a new optional key, capability, error code, detail code or method) updates the schema in the same PR that changes the backend output.
- A breaking change needs a new contract generation; the three packages then move together (`Depends: homenet (>= …)` on both frontends).

## How clients use the contract

```js
// a reply without a valid envelope is malformed (never read as data)
if (!r.envelope || r.envelope.v !== 1 || r.envelope.ok !== (r.ok !== false)) throw malformed();
// features are detected through capabilities
if (st.capabilities && st.capabilities.vps_nodes === true) showNodes();
```

Rules:

- **Envelope:** mandatory. `code` is `"ok"` or the reply's `E_*` code; `detail_code` (failures only) is the ASCII reason or the first field-error code; `path` is the first field-error path.
- **Features:** a control is shown only when its capability key says so. A missing key means the control is hidden and the page still works.
- **Forbidden comparisons:** `contract ==` / `contract ===` (and the reversed form) are forbidden in shipped JavaScript; use `>=`. A static guard over `homenet-web/www/*.js` and `luci-app-homenet/htdocs/**/*.js` fails on them.
- **Unknown values:**
  - Unknown keys and values are ignored.
  - An unknown finding severity counts as a failure (fail closed).
  - An unknown task state is shown as failed; an unknown runtime state is shown as unknown.
- **Errors:** `code` and `detail_code` are the stable keys. Display text is chosen by the client.

## Where the contract is checked

- **Go:** `internal/surface/contracts_linux_test.go` and `rpcd_ro_envelope_linux_test.go` (test-only; the router binary is unchanged). They validate live `__rpcd call` outputs and CLI JSON against the schemas, check that no body carries a removed key, and check the ACL table against the method list the backend registers.
- **homenet-web:** `homenet-web/tests/contracts.test.js` and `homenet-web/tests/test_homenet_web_pkg.py`. They validate the mock transport, the QA stub and the `api.js` adapter fixtures against the schemas, and check the ACL file, the UCI default and the init-script port checks.
- **Repository:** `tests/test_contracts.py`. It runs the luci ACL parity against `acl-groups.json`, the luci launcher's port checks against `uci-homenet_web.json`, the no-version-equality guard and the one-way dependency guard.

## v4.12.0 compatibility

- For subscription URL writes, `secret_set` accepts `fields` with the saved revision as a decimal string in `base` and either `add` (new ID) or `replace` (existing ID) plus `match` (current fingerprint). A stale binding or an unguarded write to a bound subscription returns `E_CONFLICT`. Refresh the page and reload the saved intent. Do not automatically repeat a write.
- `task_start_adopt` accepts the preview code and optional `confirm_window` with string value `1`. The window gate still applies when already required.
- The VPS export holds at most 16 importable entries. A process can be running while its export is limited. An ACME task may return `verification` as `pending`, `verified` or `rolled_back`. No value means no explicit handshake outcome. Completion alone does not establish that the service loaded a certificate.
