package intent

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// TestStaticPayloadsMatchTables rebuilds capabilities and enums from the Go
// tables and requires the static JSON to be identical (no drift possible).
func TestStaticPayloadsMatchTables(t *testing.T) {
	protos := []any{}
	for _, p := range Protocols() {
		protos = append(protos, map[string]any{"name": p.Name(), "min_core": p.MinCore(), "inbound": p.Inbound(),
			"outbound": p.Outbound(), "public": p.PublicOK(), "cert_required": p.NeedsCert(),
			"inbound_min_core": p.InboundMinCore()}) // T-C V2-3: + inbound_min_core
	}
	caps := map[string]any{"schema_version": SchemaVersion, "min_core": baseCore, "protocols": protos,
		"features": map[string]any{"intent_store": true, "secret_store": true, "v4_compiler": true, // T-C V2-3: v4_compiler true
			"inbound_export": true, "nezha_pull": true, "vps_deploy": true}, // T-C V2-3: inbound_export true  // T-C V2-4: nezha_pull true  // T-C V2-5: vps_deploy true
		"limits": map[string]any{"airports": MaxAirports, "self_nodes": MaxSelfNodes, "self_pools": MaxSelfPools,
			"pool_members": MaxPoolMember, "custom_rules": MaxRules, "tunnels": MaxTunnels, "tunnel_cidrs": MaxTunnelCIDR,
			"lan_allow": MaxLANAllow, "listeners": MaxListeners, "vps_whitelist": MaxWhitelist, "intent_bytes": MaxFileBytes,
			"secrets_bytes": vault.MaxFileBytes, "domain_list_entries": vault.MaxDomainEntries, "url_length": vault.MaxURLLen}}
	enums := map[string]any{"regions": Regions, "roles": Roles, "pool_strategies": PoolStrategies, "rule_types": RuleTypes,
		"rule_targets": append([]string{"DIRECT", "REJECT", "PROXY", "LOW_COST", "pool:<id>"}, GroupTargets...), "listener_modes": listenerModes,
		"rule_set_behaviors": RuleSetBehaviors, "rule_set_formats": RuleSetFormats, // v1.6.0 PR C
		"listener_protocols": ListenerProtocols, "route_modes": routeModes, "geodata_loader": geodataLoaders,
		"find_process_mode": findProcModes, "rule_profile": ruleProfiles, "sensitive_fallback": sensitiveFallbk,
		"secret_types": vault.Types, "node_protocols": vault.NodeProtocols, "error_codes": vault.FieldCodes,
		"nezha_tools": DefaultNezhaTools, "node_modes": nodeModes} // T-C: + node_modes
	for name, pair := range map[string][2]any{"capabilities": {caps, Capabilities()}, "enums": {enums, Enums()}} {
		want, _ := json.Marshal(pair[0])
		var a, b any
		json.Unmarshal(want, &a)
		if err := json.Unmarshal(pair[1].(json.RawMessage), &b); err != nil || !reflect.DeepEqual(a, b) {
			t.Fatalf("%s static payload drifted from the Go tables:\n%s", name, want)
		}
	}
}

// Behaviour pinned by the table-driven validator (each case was a hand
// written branch before): null handling, defaults of absent sections and
// first-wins duplicate reporting.

func TestSchemaNullHandlingRejectsNullWhereNotAllowed(t *testing.T) {
	cases := []struct {
		fn         func(m map[string]any)
		path, code string
	}{
		{func(m map[string]any) { item(m, "airports", 0)["label"] = nil }, "airports[0].label", vault.CodeType},
		{func(m map[string]any) { item(m, "airports", 0)["subscription_ref"] = nil }, "airports[0].subscription_ref", vault.CodeType},
		{func(m map[string]any) { m["inbound"] = nil }, "inbound", vault.CodeType},
		{func(m map[string]any) { sec(m, "inbound")["lan_allow"] = nil }, "inbound.lan_allow", vault.CodeType},
		{func(m map[string]any) { item(m, "custom_rules", 0)["no_resolve"] = nil }, "custom_rules[0].no_resolve", vault.CodeType},
	}
	for i, c := range cases {
		if r := mutate(t, c.fn); !hasErr(r, c.path, c.code) {
			t.Errorf("case %d: want %s/%s, got %v", i, c.path, c.code, r.Errors)
		}
	}
	// Explicit nulls that are allowed stay null (or mean "absent").
	r := mutate(t, func(m map[string]any) {
		m["personal_ref"] = nil
		m["general"] = nil
		m["nezha"] = nil
		sec(m, "sensitive")["ai"] = nil
		m["custom_rules"] = []any{}
	})
	if len(r.Errors) != 0 || r.Doc["personal_ref"] != nil || sec(r.Doc, "general")["ipv6"] != true ||
		sec(sec(r.Doc, "sensitive"), "ai")["fail_closed"] != true || sec(r.Doc, "nezha")["pat_ref"] != nil {
		t.Fatalf("null-as-absent: %v", r.Errors)
	}
}

func TestSchemaAbsentInboundDefaults(t *testing.T) {
	r := mutate(t, func(m map[string]any) { delete(m, "inbound") })
	in := sec(r.Doc, "inbound")
	if len(r.Errors) != 0 || in["enabled"] != false || len(in["listeners"].([]any)) != 0 || len(in["lan_allow"].([]any)) != 0 {
		t.Fatalf("inbound defaults: %v %v", r.Errors, in)
	}
}

func TestSchemaDuplicateMembersRejectedOnce(t *testing.T) {
	r := mutate(t, func(m map[string]any) { item(m, "self_pools", 0)["members"] = []any{"n1", "n2", "n1", "n1"} })
	n := 0
	for _, e := range r.Errors {
		if e.Code == vault.CodeDuplicate {
			n++
		}
	}
	if n != 2 || !hasErr(r, "self_pools[0].members[2]", vault.CodeDuplicate) {
		t.Fatalf("duplicates: %v", r.Errors)
	}
}
