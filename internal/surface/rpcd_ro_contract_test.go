// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

// v2.0.0: contract 3 / contract_max 3; the capabilities feature map (no
// envelope_v3: the envelope is mandatory). The exact shape is pinned here.
func TestContractScalarAndCapabilities(t *testing.T) {
	want := map[string]any{"acme": true /* B3b: task_start_acme_renew */, "ca_fingerprint": true, "network_preset": true, "probe_scope": true, // B3: ca_fingerprint wired
		"vps_protocols": []any{"hysteria2", "vless-reality", "vless-ws-tls"}} // B2: + vless-ws-tls
	want["ca_fingerprint_protocols"] = []any{"anytls", "vless-ws-tls"} // B3: never hysteria2 / vless-reality
	want["smart_toggle"] = true
	want["web_config"] = true // v1.5.0 PR L: console entry
	want["adopt"], want["rule_sets"] = true, true
	want["data_refresh"], want["smart_lightgbm"] = true, true // v2.0.0
	want["fast_recovery"], want["dns_evidence"] = true, true
	want["dns_aaaa"] = true
	want["recovery_traffic"], want["service_trace"] = true, true
	want["media_exits"] = true
	want["path_groups"] = true
	want["exit_recovery"] = true
	want["business_rules"] = true
	want["rule_switches"] = true
	want["layered_rules"] = true
	want["network_review"] = true
	want["service_routes"], want["rule_inspection"] = true, true
	want["rule_sets_inline"], want["via_auto"] = true, true // v2.1.0
	want["inbound_quick"], want["tailscale_exit"] = true, true
	want["sub_update"] = true   // v2.1.3
	want["vps_discover"] = true // v2.2.0
	want["vps_nodes"] = true    // v2.3.0
	var st map[string]any
	if err := json.Unmarshal(statusCapabilities(), &st); err != nil || !reflect.DeepEqual(st, want) {
		t.Fatalf("status.capabilities %s", statusCapabilities())
	}
	var ig, base map[string]any
	if err := json.Unmarshal(intentCapabilities(), &ig); err != nil {
		t.Fatalf("intent_get.capabilities not JSON: %v", err)
	}
	json.Unmarshal(intent.Capabilities(), &base)
	for k, v := range want {
		if !reflect.DeepEqual(ig[k], v) {
			t.Fatalf("intent_get.capabilities.%s = %v", k, ig[k])
		}
		delete(ig, k)
	}
	if !reflect.DeepEqual(ig, base) {
		t.Fatal("intent_get.capabilities lost or changed a v2 key")
	}
	out := map[string]any{}
	addContract(out, statusCapabilities())
	if out["contract"] != 4 || out["contract_max"] != 4 || len(out) != 3 {
		t.Fatalf("contract keys %v", out)
	}
	cfgEnv(t)
	g := runIntentGet(nil)
	if g["contract"] != 4 || g["contract_max"] != 4 {
		t.Fatalf("intent_get contract %v / %v", g["contract"], g["contract_max"])
	}
}
