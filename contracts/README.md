<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# contracts/: the client-facing contract (single source of truth)

This directory is the one place the clients (`luci-app-homenet`, `homenet-web`) and the `homenet` backend agree on. It holds data only: no code here is linked into the router binary or shipped in any IPK. The tests in each package read these files. Apart from its own files, a client package may read nothing outside `contracts/`.

| File | What it pins |
|---|---|
| `status.schema.json` | `status` reply: envelope, runtime / memory / oom / tx blocks, `contract` (frozen 2), `contract_max`, `capabilities` |
| `intent_get.schema.json` | `intent_get` reply: envelope, `secrets_meta`, the static `capabilities` tables plus the Contract v3 keys. The intent document itself is validated by the backend and is only typed here. |
| `audit_v4.schema.json` | `audit_v4` reply and the shared finding shape `{code, severity, path}` |
| `render_report.schema.json` | `render_report` summary fields (`generation_id`, `can_apply`, `findings`, `diff`, hashes) |
| `task_status.schema.json` | `task_status` result envelope (state set, result / warn_codes / attribution) |
| `task_accepted.schema.json` | the immediate `task_start_*` acceptance (`state: queued`) |
| `capabilities.schema.json` | the Contract v3 feature map |
| `envelope.schema.json` | the additive §20 result envelope (top-level `envelope` on every reply that carries `ok`): `{v: 1, ok, code: "ok" \| E_*, detail_code?, path?, data?: {states}}`. Strict (`additionalProperties: false`), closed code sets. Pick `$defs/status_envelope` for `status`, `$defs/audit_envelope` for `audit`, `$defs/plain_envelope` for everything else and every failure. |
| `error.schema.json` | the standard error envelope: `ok:false`, `error` (plus `code` on config / report methods), optional `errors[]{path, code}` |
| `acl-groups.json` | the 23 `homenet` methods in the read / diag / admin groups, per-package group names and package extras (homenet-web: `session` `access` / `destroy` in read; luci: `uci get` on `homenet_web`) |
| `uci-homenet_web.json` | `/etc/config/homenet_web` `main`: `port` (default 8090, 1024–65535, reserved 80 / 443 / 9090) and `enabled` (default 1). The file is not called `config.json` because the repository's sensitive-filename guard refuses that name. |

## Schema dialect

The schemas are JSON Schema draft 2020-12, written in a small subset that the test validators implement by hand (no dependency in any language):

- `type`;
- `const` and `enum`;
- `required` and `properties`;
- `additionalProperties`: `true`, or a schema;
- `items`;
- `$ref`, either local (`#/$defs/...`) or to a sibling file (`other.schema.json` or `other.schema.json#/$defs/...`).

Any other keyword in a schema fails the tests, so a schema can never claim more than the tests actually check.

The reply schemas are **permissive for additive fields**: their objects keep `additionalProperties: true`. The envelope schema is the exception: it is fully strict, because it is the closed machine-code surface. They are **strict** on what clients depend on: required keys, types, the task state set, the finding severity set, the error code set, and the frozen `contract: 2`.

## Versioning

- Every file carries `"x-contract-version": N`, equal to the backend's `contract_max` (currently **3**). The tests check that each file has the same version as `contractMax` in `internal/surface/rpcd_ro_contract.go`.
- The scalar `contract` stays **2** for luci-app-homenet ≤ 1.0.0-18 and is frozen. It is never raised, and no client may compare it with `==` or `===`.
- An additive change (a new optional key, capability, error code or method) keeps old clients working. It updates the schema in the same PR that changes the backend output. A new error code or method is listed here before it ships.
- A breaking change (removing or retyping a key that a client reads) needs a new `contract_max` generation and a Gate decision. The backend keeps answering the old shape for older clients.

## How clients gate features

Clients detect features. They never check a version number for equality.

```js
// enable a Contract v3 control only when the backend says so
const v3 = typeof st.contract_max === 'number' && st.contract_max >= 3;
if (v3 && st.capabilities && st.capabilities.vps_cleanup === true) showCleanup();
if (v3 && Array.isArray(st.capabilities && st.capabilities.vps_protocols)
    && st.capabilities.vps_protocols.includes('vless-ws-tls')) showCdnDeploy();
```

Rules:

- **Requirements:** a feature needs `contract_max >= N` **and** its capability key. A missing key, or a backend older than N, means the control is hidden and the page still works.
- **Forbidden comparisons:** `contract ==` / `contract ===` (and the reversed form) are forbidden in shipped JavaScript. A static guard over `homenet-web/www/*.js` and `luci-app-homenet/htdocs/**/*.js` fails on them.
- **Unknown values:**
  - Unknown keys and values are ignored.
  - An unknown finding severity counts as a failure (fail closed).
  - An unknown task state is shown as failed.
- **Errors:** the machine code (`error`) is the stable key. Display text is chosen by the client, and `detail` is only a diagnostic.

### The §20 envelope

Every reply that carries `ok` also carries `envelope`, derived from the same reply, so the two never disagree; every legacy key and value is unchanged. Use it only when `capabilities.envelope_v3 === true` **and** it validates; otherwise read the legacy fields.

- `code` is `"ok"` or the reply's `E_*` code; `detail_code` (failures only) maps the English `detail` / `reason`, or the first field-error code; `path` is the first field-error path. An unmapped detail has no `detail_code`.
- `data.states` (status and audit only) gives ASCII codes for the display state values (`running`, `stopped`, `loaded`, `configured`, `passive_read_only`, ...). If any state value is unknown to the backend table, `data` is omitted entirely, never guessed.
- New codes are added to the schema in the same PR as the backend table; the tests check the tables, the schema enums and the source literals against each other.

## Where the contract is checked

- **Go:** `internal/surface/contracts_linux_test.go` (test-only; the router binary is unchanged). It validates the v1 / v2 compatibility goldens and live `__rpcd call` outputs against the schemas. It also checks the ACL table against the method list the backend registers.
- **homenet-web:** `homenet-web/tests/contracts.test.js` and `homenet-web/tests/test_homenet_web_pkg.py`. They validate the mock transport, the QA stub and the `api.js` adapter fixtures against the schemas, and check the ACL file, the UCI default and the init-script port checks.
- **Repository:** `tests/test_contracts.py`. It runs the luci ACL parity against `acl-groups.json`, the luci launcher's port checks against `uci-homenet_web.json`, the no-version-equality guard and the one-way dependency guard.
