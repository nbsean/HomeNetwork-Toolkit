// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// ubus contract (v2.0.0): contract 3, contract_max 3. Every reply carries
// the mandatory envelope; capabilities carries the structured feature map
// (status: only these keys; intent_get: the static intent payload plus the
// same keys). Clients feature-detect through capabilities.
//
// Every key is static data derived from the Go tables (vps_protocols from
// the nezha deploy validator table, ca_fingerprint_protocols from the vault
// node field table: the only node protocols accepting ca_sha256; B3); none
// carries configuration content. acme is true since B3b: the
// router-triggered renew (task_start_acme_renew) exists.
const (
	contractVersion = 4
	contractMax     = 4
)

// contractCapsFields is the Contract v3 feature map as a JSON object body
// (sorted keys, no braces).
func contractCapsFields() string {
	return `"acme":true,"ca_fingerprint":true,` +
		`"ca_fingerprint_protocols":["` + strings.Join(vault.CAPinProtocols(), `","`) + `"],` +
		`"network_preset":true,"probe_scope":true,"smart_toggle":true,"web_config":true,"adopt":true,"rule_sets":true,"data_refresh":true,"smart_lightgbm":true,"rule_sets_inline":true,"via_auto":true,"service_routes":true,"fast_recovery":true,"dns_evidence":true,"dns_aaaa":true,"recovery_traffic":true,"service_trace":true,"rule_switches":true,"media_exits":true,"path_groups":true,"exit_recovery":true,"business_rules":true,"layered_rules":true,"network_review":true,"rule_inspection":true,"inbound_quick":true,"tailscale_exit":true,"sub_update":true,"vps_discover":true,"vps_nodes":true,` +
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
