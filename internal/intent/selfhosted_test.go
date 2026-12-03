package intent

import (
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// B2 pure self-hosted mode (airports: 0). Synthetic refs only.

const selfHostedDoc = `{"schema_version": 1,
 "self_nodes": [{"id": "n1", "region": "HK", "node_ref": "node_a", "mode": "direct", "via": null}],
 "self_pools": [{"id": "p1", "members": ["n1"]}],
 "general": {"default_landing_pool": "p1"}}`

func TestSelfHostedZeroAirportsValid(t *testing.T) {
	for name, mod := range map[string]func(m map[string]any){
		"absent": func(map[string]any) {},
		"empty":  func(m map[string]any) { m["airports"] = []any{} },
	} {
		m := decode(t, selfHostedDoc).(map[string]any)
		mod(m)
		r := Validate(m, refs)
		if len(r.Errors) != 0 {
			t.Fatalf("%s: %v", name, r.Errors)
		}
		if a, ok := r.Doc["airports"].([]any); !ok || len(a) != 0 {
			t.Fatalf("%s: normalized airports = %v", name, r.Doc["airports"])
		}
	}
}

func TestSelfHostedDegenerateCasesRejected(t *testing.T) {
	cases := []struct {
		name       string
		fn         func(m map[string]any)
		path, code string
	}{
		{"no self nodes", func(m map[string]any) {
			delete(m, "self_nodes")
			delete(m, "self_pools")
			delete(m, "general")
		}, "airports", vault.CodeRequired},
		{"empty doc", func(m map[string]any) {
			for k := range m {
				delete(m, k)
			}
		}, "airports", vault.CodeRequired},
		{"no landing pool", func(m map[string]any) { delete(m, "general") }, "general.default_landing_pool", vault.CodeRequired},
		{"null landing pool", func(m map[string]any) { sec(m, "general")["default_landing_pool"] = nil }, "general.default_landing_pool", vault.CodeRequired},
		{"relay via role", func(m map[string]any) {
			n := item(m, "self_nodes", 0)
			n["mode"], n["via"] = "relay", map[string]any{"role": "standard"}
		}, "self_nodes[0].via", vault.CodeConflict},
		{"relay via airport", func(m map[string]any) {
			n := item(m, "self_nodes", 0)
			n["mode"], n["via"] = "relay", map[string]any{"airport": "s1"}
		}, "self_nodes[0].via", vault.CodeConflict},
		{"relay via null", func(m map[string]any) {
			n := item(m, "self_nodes", 0)
			n["mode"], n["via"] = "relay", nil
		}, "self_nodes[0].via", vault.CodeRequired},
		{"airports malformed", func(m map[string]any) { m["airports"] = "x" }, "airports", vault.CodeType},
	}
	for _, c := range cases {
		m := decode(t, selfHostedDoc).(map[string]any)
		c.fn(m)
		r := Validate(m, refs)
		if !hasErr(r, c.path, c.code) {
			t.Errorf("%s: want %s/%s, got %v", c.name, c.path, c.code, r.Errors)
		}
	}
	// relay via airport is exactly one B2 conflict on via itself (B3: no
	// second via.airport ref_missing on top of it).
	m := decode(t, selfHostedDoc).(map[string]any)
	n := item(m, "self_nodes", 0)
	n["mode"], n["via"] = "relay", map[string]any{"airport": "s1"}
	if r := Validate(m, refs); len(r.Errors) != 1 || !hasErr(r, "self_nodes[0].via", vault.CodeConflict) {
		t.Fatalf("relay via airport: %v", r.Errors)
	}
	// malformed airports adds no B2 finding on top of the type error.
	m = decode(t, selfHostedDoc).(map[string]any)
	m["airports"] = "x"
	if r := Validate(m, refs); len(r.Errors) != 1 {
		t.Fatalf("malformed airports: %v", r.Errors)
	}
}

// With >= 1 airport nothing changes: a relay node and no landing pool are
// still fine.
func TestSelfHostedRulesOnlyApplyWithoutAirports(t *testing.T) {
	r := mutate(t, func(m map[string]any) { sec(m, "general")["default_landing_pool"] = nil })
	if len(r.Errors) != 0 {
		t.Fatalf("%v", r.Errors)
	}
}
