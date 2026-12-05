// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

// v1.3 B1: contract stays 2 (LuCI 1.0.0-16 / -18 gate on contract === 2);
// contract_max 3 and the capabilities feature map are additive. The exact
// shape is pinned here.
func TestContractScalarAndCapabilities(t *testing.T) {
	want := map[string]any{"acme": true /* B3b: task_start_acme_renew */, "ca_fingerprint": true, "network_preset": true, "probe_scope": true, // B3: ca_fingerprint wired
		"vps_cleanup": true, "vps_protocols": []any{"hysteria2", "vless-reality", "vless-ws-tls"}} // B2: + vless-ws-tls
	want["ca_fingerprint_protocols"] = []any{"anytls", "vless-ws-tls"} // B3: never hysteria2 / vless-reality
	want["envelope_v3"] = true                                         // v1.4 A1: §20 envelope
	want["smart_toggle"] = true
	want["web_config"] = true                     // v1.5.0 PR L: console entry
	want["adopt"], want["rule_sets"] = true, true // v1.6.0 PR C                                        // v1.5.0 PR A: general.smart_core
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
	if out["contract"] != 2 || out["contract_max"] != 3 || len(out) != 3 {
		t.Fatalf("contract keys %v", out)
	}
	cfgEnv(t)
	g := runIntentGet(nil)
	if g["contract"] != 2 || g["contract_max"] != 3 {
		t.Fatalf("intent_get contract %v / %v", g["contract"], g["contract_max"])
	}
}
