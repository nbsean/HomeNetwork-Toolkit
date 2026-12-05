// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// ubus contract negotiation (v1.3 B1, Contract v3 foundation).
//
// contract stays 2: luci-app-homenet 1.0.0-16 / 1.0.0-18 gate their v2
// controls on `contract === 2` (status and intent_get), so raising the
// scalar would hide them against a newer backend. Contract v3 is announced
// additively instead:
//
//   - contract_max (3) is the highest contract generation this backend
//     speaks;
//   - capabilities carries the structured feature map. Clients newer than
//     1.0.0-18 must feature-detect through these keys, never through
//     `contract`. status gets a top-level capabilities object holding only
//     these keys; intent_get already has a capabilities object (protocol
//     table, features, limits), which gains the same keys.
//
// Every key is static data derived from the Go tables (vps_protocols from
// the nezha deploy validator table, ca_fingerprint_protocols from the vault
// node field table: the only node protocols accepting ca_sha256; B3); none
// carries configuration content. acme is true since B3b: the
// router-triggered renew (task_start_acme_renew) exists.
const (
	contractVersion = 2
	contractMax     = 3
)

// contractCapsFields is the Contract v3 feature map as a JSON object body
// (sorted keys, no braces).
func contractCapsFields() string {
	return `"acme":true,"ca_fingerprint":true,` +
		`"ca_fingerprint_protocols":["` + strings.Join(vault.CAPinProtocols(), `","`) + `"],` +
		`"envelope_v3":true,"network_preset":true,"probe_scope":true,"smart_toggle":true,"vps_cleanup":true,"web_config":true,"adopt":true,"rule_sets":true,` +
		`"vps_protocols":["` + strings.Join(nezha.DeployProtocols(), `","`) + `"]`
}

// statusCapabilities is status.capabilities.
func statusCapabilities() json.RawMessage {
	return json.RawMessage("{" + contractCapsFields() + "}")
}

// intentCapabilities is intent_get.capabilities: the static intent payload
// plus the Contract v3 feature keys.
func intentCapabilities() json.RawMessage {
	c := string(intent.Capabilities())
	return json.RawMessage(strings.TrimSuffix(c, "}") + "," + contractCapsFields() + "}")
}

// addContract adds the contract keys to a status / intent_get reply.
func addContract(out map[string]any, caps json.RawMessage) {
	out["contract"] = contractVersion
	out["contract_max"] = contractMax
	out["capabilities"] = caps
}
