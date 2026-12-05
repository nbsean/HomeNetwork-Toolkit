package intent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// fakeRefs is a RefLookup over a fixed table.
type fakeRefs map[string]string

func (f fakeRefs) TypeOf(ref string) (string, bool) { t, ok := f[ref]; return t, ok }

var refs = fakeRefs{"sub_a": vault.TypeURL, "sub_b": vault.TypeURL, "node_a": vault.TypeNode, "node_b": vault.TypeNode,
	"cert": vault.TypePEMPair, "ep": vault.TypeEndpoint, "panel": vault.TypeURL, "pat": vault.TypeToken,
	"pd": vault.TypeDomainList, "cred1": vault.TypeInboundCred}

// fullDoc is a valid document touching every section.
func fullDoc() string {
	return `{
 "schema_version": 1, "revision": 0,
 "general": {"ipv6": false, "geodata_loader": "standard", "find_process_mode": "strict", "health_interval_s": 600,
   "rule_profile": "minimal", "default_landing_pool": "p1", "low_cost_pool": null},
 "airports": [{"id": "s1", "role": "standard", "priority": 1, "subscription_ref": "sub_a", "filter": "(?i)hk|sg", "label": "main"},
   {"id": "s2", "role": "low_cost", "priority": 2, "subscription_ref": "sub_b", "health_interval_s": 120}],
 "self_nodes": [{"id": "n1", "region": "HK", "node_ref": "node_a", "mode": "direct", "via": null},
   {"id": "n2", "region": "US", "node_ref": "node_b", "mode": "relay", "via": {"airport": "s1", "region": "JP"}}],
 "self_pools": [{"id": "p1", "members": ["n1", "n2"], "strategy": "url-test"}, {"id": "p2", "members": ["n2"]}],
 "sensitive": {"ai": {"pools": ["p1"], "fail_closed": true, "fallback": "REJECT"}, "hq_ip": {"pools": [], "fail_closed": false, "fallback": "PROXY"}},
 "custom_rules": [{"type": "DOMAIN-SUFFIX", "value": "Example.invalid", "target": "pool:p2"},
   {"type": "IP-CIDR", "value": "10.1.2.3/8", "target": "DIRECT", "no_resolve": true},
   {"type": "DST-PORT", "value": "8000-8100", "target": "REJECT"}, {"type": "PROCESS-NAME", "value": "app.exe", "target": "PROXY"},
   {"type": "GEOSITE", "value": "category-ads", "target": "LOW_COST"}],
 "tunnels": [{"id": "t1", "cidrs": ["100.64.0.0/10", "fd00::/8"], "fake_ip_filter": ["+.corp.invalid"]}],
 "personal_ref": "pd",
 "inbound": {"enabled": true, "lan_allow": ["192.168.1.0/24"], "listeners": [
   {"id": "l1", "mode": "local", "protocol": "socks", "listen": "127.0.0.1", "port": 7891, "cred_ref": "cred1"},
   {"id": "l2", "mode": "public", "protocol": "trojan", "listen": "0.0.0.0", "port": 8443, "cert_ref": "cert", "endpoint_ref": "ep"},
   {"id": "l3", "mode": "local", "protocol": "mixed", "listen": "100.64.1.1", "port": 7892}]},
 "nezha": {"enabled": true, "panel_ref": "panel", "pat_ref": "pat", "vps_whitelist": [3, 1], "tools": ["server.list"]}
}`
}

func decode(t *testing.T, s string) any {
	t.Helper()
	v, err := DecodeJSON([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// mutate decodes fullDoc, applies fn, and validates.
func mutate(t *testing.T, fn func(m map[string]any)) Result {
	t.Helper()
	m := decode(t, fullDoc()).(map[string]any)
	fn(m)
	return Validate(m, refs)
}

func hasErr(r Result, path, code string) bool {
	for _, e := range r.Errors {
		if e.Path == path && e.Code == code {
			return true
		}
	}
	return false
}

func wantErr(t *testing.T, r Result, path, code string) {
	t.Helper()
	if !hasErr(r, path, code) {
		t.Fatalf("want %s/%s, got %v", path, code, r.Errors)
	}
}

func sec(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }
func item(m map[string]any, k string, i int) map[string]any {
	return m[k].([]any)[i].(map[string]any)
}

func TestValidateFullDocumentAndDefaults(t *testing.T) {
	r := Validate(decode(t, fullDoc()), refs)
	if len(r.Errors) != 0 {
		t.Fatalf("valid doc refused: %v", r.Errors)
	}
	if sec(r.Doc, "general")["ipv6"] != false || item(r.Doc, "self_pools", 1)["strategy"] != "fallback" {
		t.Fatal("explicit value or default lost")
	}
	if item(r.Doc, "custom_rules", 0)["value"] != "example.invalid" || item(r.Doc, "custom_rules", 1)["value"] != "10.0.0.0/8" {
		t.Fatal("rule values not normalized")
	}
	if len(r.Uses) != 10 {
		t.Fatalf("ref uses = %d", len(r.Uses))
	}
	min := Validate(decode(t, `{"airports":[{"id":"a","role":"standard","priority":1,"subscription_ref":"sub_a"}]}`), refs)
	if len(min.Errors) != 0 {
		t.Fatalf("minimal doc: %v", min.Errors)
	}
	g := sec(min.Doc, "general")
	if g["ipv6"] != true || g["geodata_loader"] != "memconservative" || g["find_process_mode"] != "off" ||
		g["health_interval_s"] != 300 || g["rule_profile"] != "standard" {
		t.Fatalf("general defaults: %v", g)
	}
	ai := sec(sec(min.Doc, "sensitive"), "ai")
	if ai["fail_closed"] != true || len(ai["pools"].([]any)) != 0 {
		t.Fatalf("sensitive defaults: %v", ai)
	}
	if n := sec(min.Doc, "nezha"); n["enabled"] != false || n["pat_ref"] != nil {
		t.Fatalf("nezha defaults: %v", n)
	}
}

func TestValidateRejectsUnknownKeysWithoutEcho(t *testing.T) {
	r := mutate(t, func(m map[string]any) {
		m["extra"] = 1
		sec(m, "general")["CANARY-key"] = 1
		item(m, "airports", 0)["url"] = "x"
	})
	wantErr(t, r, "extra", vault.CodeUnknownKey)
	wantErr(t, r, "general.*", vault.CodeUnknownKey)
	wantErr(t, r, "airports[0].url", vault.CodeUnknownKey)
	b, _ := json.Marshal(r.Errors)
	if strings.Contains(string(b), "CANARY") || r.Doc != nil {
		t.Fatal("unknown key echoed or doc returned on failure")
	}
}

func TestValidateRejectsSensitiveStrings(t *testing.T) {
	secrets := []string{"https" + "://x.invalid/s?k=CANARY", "ss" + "://CANARY", "anytls" + "://CANARY", "vless" + "://CANARY",
		"nzp_CANARYabcdefgh", "11111111-2222-4333-" + "8444-555555555555", "-----BEGIN CANARY", "Bearer CANARY", "ghp_" + "CANARYaaaaaaaaaaaaaaaaaaaa",
		"token=CANARY"}
	for i, s := range secrets {
		r := mutate(t, func(m map[string]any) { item(m, "airports", 0)["filter"] = s })
		if !hasErr(r, "airports[0].filter", vault.CodeSensitive) {
			t.Errorf("secret family #%d not flagged as sensitive: %v", i, r.Errors)
		}
		b, _ := json.Marshal(r.Errors)
		if strings.Contains(string(b), "CANARY") {
			t.Fatalf("error echoes the value (#%d)", i)
		}
	}
	r := mutate(t, func(m map[string]any) { item(m, "custom_rules", 0)["value"] = "https" + "://x.invalid" })
	wantErr(t, r, "custom_rules[0].value", vault.CodeSensitive)
	r = mutate(t, func(m map[string]any) { item(m, "airports", 0)["filter"] = "nzp_CANARYxxxxxxxx" })
	wantErr(t, r, "airports[0].filter", vault.CodeSensitive)
}

func TestValidateRejectsTypeRangeAndCountViolations(t *testing.T) {
	cases := []struct {
		fn         func(m map[string]any)
		path, code string
	}{
		{func(m map[string]any) { sec(m, "general")["ipv6"] = "yes" }, "general.ipv6", vault.CodeType},
		{func(m map[string]any) { sec(m, "general")["health_interval_s"] = json.Number("59") }, "general.health_interval_s", vault.CodeRange},
		{func(m map[string]any) { sec(m, "general")["health_interval_s"] = json.Number("60.5") }, "general.health_interval_s", vault.CodeType},
		{func(m map[string]any) { sec(m, "general")["rule_profile"] = "max" }, "general.rule_profile", vault.CodeEnum},
		// B2: 0 airports is allowed; fullDoc's relay n2 then has no airport.
		{func(m map[string]any) { m["airports"] = []any{} }, "self_nodes[1].via", vault.CodeConflict},
		{func(m map[string]any) { delete(m, "airports") }, "self_nodes[1].via", vault.CodeConflict},
		{func(m map[string]any) { item(m, "airports", 0)["priority"] = json.Number("9") }, "airports[0].priority", vault.CodeRange},
		{func(m map[string]any) { item(m, "airports", 1)["priority"] = json.Number("1") }, "airports[1].priority", vault.CodeDuplicate},
		{func(m map[string]any) { item(m, "airports", 0)["role"] = "low_cost" }, "airports", vault.CodeRequired},
		{func(m map[string]any) { item(m, "airports", 0)["role"] = "premium" }, "airports[0].role", vault.CodeEnum},
		{func(m map[string]any) { item(m, "airports", 0)["filter"] = "(" }, "airports[0].filter", vault.CodePattern},
		{func(m map[string]any) { item(m, "airports", 0)["label"] = strings.Repeat("x", 33) }, "airports[0].label", vault.CodeRange},
		{func(m map[string]any) { item(m, "airports", 0)["label"] = "  " }, "airports[0].label", vault.CodeRequired},
		{func(m map[string]any) { item(m, "airports", 0)["label"] = "a\tb" }, "airports[0].label", vault.CodePattern},
		{func(m map[string]any) { item(m, "airports", 1)["id"] = "s1" }, "airports[1].id", vault.CodeDuplicate},
		{func(m map[string]any) { item(m, "self_nodes", 0)["id"] = "p1" }, "self_pools[0].id", vault.CodeDuplicate},
		{func(m map[string]any) { item(m, "airports", 0)["id"] = "1abc" }, "airports[0].id", vault.CodePattern},
		{func(m map[string]any) { item(m, "self_nodes", 0)["region"] = "CN" }, "self_nodes[0].region", vault.CodeEnum},
		{func(m map[string]any) { delete(item(m, "self_nodes", 0), "via") }, "self_nodes[0].via", vault.CodeRequired},
		{func(m map[string]any) { item(m, "self_pools", 0)["members"] = []any{} }, "self_pools[0].members", vault.CodeCount},
		{func(m map[string]any) { item(m, "self_pools", 0)["members"] = []any{"n1", "n1"} }, "self_pools[0].members[1]", vault.CodeDuplicate},
		{func(m map[string]any) { item(m, "self_pools", 0)["strategy"] = "random" }, "self_pools[0].strategy", vault.CodeEnum},
		{func(m map[string]any) { sec(m, "nezha")["vps_whitelist"] = []any{json.Number("0")} }, "nezha.vps_whitelist[0]", vault.CodeRange},
		{func(m map[string]any) { sec(m, "nezha")["vps_whitelist"] = []any{json.Number("2"), json.Number("2")} }, "nezha.vps_whitelist[1]", vault.CodeDuplicate},
		{func(m map[string]any) { m["schema_version"] = json.Number("2") }, "schema_version", vault.CodeRange},
		{func(m map[string]any) { m["self_nodes"] = "x" }, "self_nodes", vault.CodeType},
	}
	for i, c := range cases {
		r := mutate(t, c.fn)
		if !hasErr(r, c.path, c.code) {
			t.Errorf("case %d: want %s/%s, got %v", i, c.path, c.code, r.Errors)
		}
	}
}

func TestValidateRejectsMissingOrMistypedRefs(t *testing.T) {
	r := mutate(t, func(m map[string]any) {
		item(m, "airports", 0)["subscription_ref"] = "absent"
		item(m, "self_nodes", 0)["node_ref"] = "sub_a"
		sec(m, "nezha")["pat_ref"] = "panel"
		m["personal_ref"] = "Bad-Ref"
	})
	wantErr(t, r, "airports[0].subscription_ref", vault.CodeRefMissing)
	wantErr(t, r, "self_nodes[0].node_ref", vault.CodeRefType)
	wantErr(t, r, "nezha.pat_ref", vault.CodeRefType)
	wantErr(t, r, "personal_ref", vault.CodePattern)
	r = mutate(t, func(m map[string]any) {
		item(m, "self_nodes", 1)["via"] = map[string]any{"airport": "zz"}
		item(m, "self_pools", 0)["members"] = []any{"n9"}
		sec(m, "general")["default_landing_pool"] = "p9"
		item(m, "custom_rules", 0)["target"] = "pool:p9"
		sec(sec(m, "sensitive"), "ai")["pools"] = []any{"p9"}
	})
	wantErr(t, r, "self_nodes[1].via.airport", vault.CodeRefMissing)
	wantErr(t, r, "self_pools[0].members[0]", vault.CodeRefMissing)
	wantErr(t, r, "general.default_landing_pool", vault.CodeRefMissing)
	wantErr(t, r, "custom_rules[0].target", vault.CodeRefMissing)
	wantErr(t, r, "sensitive.ai.pools[0]", vault.CodeRefMissing)
	// Structure-only validation (nil lookup) still reports the reference.
	if res := Validate(decode(t, fullDoc()), nil); len(res.Errors) != 0 || len(res.Uses) != 10 {
		t.Fatalf("nil lookup: %v", res.Errors)
	}
}

func TestValidateRejectsConflictingCombinations(t *testing.T) {
	cases := []struct {
		fn         func(m map[string]any)
		path, code string
	}{
		{func(m map[string]any) { item(m, "self_nodes", 0)["via"] = map[string]any{"role": "standard"} }, "self_nodes[0].via", vault.CodeConflict},
		{func(m map[string]any) { item(m, "self_nodes", 1)["via"] = nil }, "self_nodes[1].via", vault.CodeRequired},
		{func(m map[string]any) { item(m, "self_nodes", 1)["via"] = map[string]any{"role": "fallback"} }, "self_nodes[1].via.role", vault.CodeEnum},
		{func(m map[string]any) {
			item(m, "self_nodes", 1)["via"] = map[string]any{"role": "standard", "airport": "s1"}
		}, "self_nodes[1].via", vault.CodeConflict},
		{func(m map[string]any) { sec(sec(m, "sensitive"), "ai")["fallback"] = "PROXY" }, "sensitive.ai.fallback", vault.CodeConflict},
		{func(m map[string]any) { sec(sec(m, "sensitive"), "ai")["fallback"] = "DIRECT" }, "sensitive.ai.fallback", vault.CodeEnum},
		{func(m map[string]any) { sec(m, "sensitive")["ai"] = "DIRECT" }, "sensitive.ai", vault.CodeType},
		{func(m map[string]any) { sec(m, "general")["find_process_mode"] = "off" }, "custom_rules[3].type", vault.CodeConflict},
		{func(m map[string]any) { item(m, "custom_rules", 0)["no_resolve"] = true }, "custom_rules[0].no_resolve", vault.CodeConflict},
		{func(m map[string]any) { item(m, "custom_rules", 0)["type"] = "MATCH" }, "custom_rules[0].type", vault.CodeEnum},
		{func(m map[string]any) { item(m, "custom_rules", 0)["type"] = "AND" }, "custom_rules[0].type", vault.CodeEnum},
		{func(m map[string]any) { item(m, "custom_rules", 0)["target"] = "🚀 Proxies" }, "custom_rules[0].target", vault.CodeEnum},
		{func(m map[string]any) { item(m, "custom_rules", 2)["value"] = "9000-8000" }, "custom_rules[2].value", vault.CodePattern},
		{func(m map[string]any) { item(m, "custom_rules", 1)["value"] = "2001:db8::/32" }, "custom_rules[1].value", vault.CodePattern},
	}
	for i, c := range cases {
		if r := mutate(t, c.fn); !hasErr(r, c.path, c.code) {
			t.Errorf("case %d: want %s/%s, got %v", i, c.path, c.code, r.Errors)
		}
	}
}

func TestValidateRejectsInvalidInboundAndTunnels(t *testing.T) {
	l := func(m map[string]any, i int) map[string]any {
		return sec(m, "inbound")["listeners"].([]any)[i].(map[string]any)
	}
	cases := []struct {
		fn         func(m map[string]any)
		path, code string
	}{
		{func(m map[string]any) { l(m, 1)["protocol"] = "socks"; delete(l(m, 1), "cert_ref") }, "inbound.listeners[1].protocol", vault.CodeConflict},
		{func(m map[string]any) { l(m, 1)["protocol"] = "mixed"; delete(l(m, 1), "cert_ref") }, "inbound.listeners[1].protocol", vault.CodeConflict},
		{func(m map[string]any) { delete(l(m, 1), "cert_ref") }, "inbound.listeners[1].cert_ref", vault.CodeRequired},
		{func(m map[string]any) { l(m, 0)["cert_ref"] = "cert" }, "inbound.listeners[0].cert_ref", vault.CodeConflict},
		{func(m map[string]any) { l(m, 0)["listen"] = "0.0.0.0" }, "inbound.listeners[0].listen", vault.CodeRange},
		{func(m map[string]any) { l(m, 0)["listen"] = "192.168.9.9" }, "inbound.listeners[0].listen", vault.CodeRange},
		{func(m map[string]any) { l(m, 1)["listen"] = "127.0.0.1" }, "inbound.listeners[1].listen", vault.CodeRange},
		{func(m map[string]any) { l(m, 0)["listen"] = "localhost" }, "inbound.listeners[0].listen", vault.CodePattern},
		{func(m map[string]any) { l(m, 0)["port"] = json.Number("9090") }, "inbound.listeners[0].port", vault.CodeRange},
		{func(m map[string]any) { l(m, 0)["port"] = json.Number("1023") }, "inbound.listeners[0].port", vault.CodeRange},
		{func(m map[string]any) { l(m, 1)["port"] = json.Number("7891") }, "inbound.listeners[1].port", vault.CodeConflict},
		{func(m map[string]any) { l(m, 0)["route_mode"] = "global" }, "inbound.listeners[0].route_mode", vault.CodeEnum},
		{func(m map[string]any) { l(m, 1)["endpoint_ref"] = "cert" }, "inbound.listeners[1].endpoint_ref", vault.CodeRefType},
		{func(m map[string]any) { sec(m, "inbound")["lan_allow"] = []any{"8.8.8.0/24"} }, "inbound.lan_allow[0]", vault.CodeRange},
		{func(m map[string]any) { delete(sec(m, "inbound"), "enabled") }, "inbound.enabled", vault.CodeRequired},
		{func(m map[string]any) { item(m, "tunnels", 0)["cidrs"] = []any{"0.0.0.0/0"} }, "tunnels[0].cidrs[0]", vault.CodeRange},
		{func(m map[string]any) { item(m, "tunnels", 0)["cidrs"] = []any{"10.0.0.0/7"} }, "tunnels[0].cidrs[0]", vault.CodeRange},
		{func(m map[string]any) { item(m, "tunnels", 0)["cidrs"] = []any{"10.0.0/8"} }, "tunnels[0].cidrs[0]", vault.CodePattern},
		{func(m map[string]any) { item(m, "tunnels", 0)["fake_ip_filter"] = []any{"bad domain"} }, "tunnels[0].fake_ip_filter[0]", vault.CodePattern},
		{func(m map[string]any) { sec(m, "nezha")["tools"] = []any{"server.exec"} }, "nezha.tools[0]", vault.CodePattern},
		{func(m map[string]any) { sec(m, "nezha")["tools"] = []any{"fs.write"} }, "nezha.tools[0]", vault.CodePattern},
		{func(m map[string]any) { sec(m, "nezha")["tools"] = []any{json.Number("1")} }, "nezha.tools[0]", vault.CodeType},
	}
	for i, c := range cases {
		if r := mutate(t, c.fn); !hasErr(r, c.path, c.code) {
			t.Errorf("case %d: want %s/%s, got %v", i, c.path, c.code, r.Errors)
		}
	}
	listeners := []any{}
	for i := 0; i < MaxListeners+1; i++ {
		listeners = append(listeners, map[string]any{})
	}
	r := mutate(t, func(m map[string]any) { sec(m, "inbound")["listeners"] = listeners })
	wantErr(t, r, "inbound.listeners", vault.CodeCount)
}

func TestValidateRejectsOverLimitCounts(t *testing.T) {
	many := func(n int, mk func(i int) any) []any {
		out := []any{}
		for i := 0; i < n; i++ {
			out = append(out, mk(i))
		}
		return out
	}
	r := mutate(t, func(m map[string]any) { m["airports"] = many(MaxAirports+1, func(int) any { return map[string]any{} }) })
	wantErr(t, r, "airports", vault.CodeCount)
	r = mutate(t, func(m map[string]any) {
		m["custom_rules"] = many(MaxRules+1, func(int) any { return map[string]any{} })
	})
	wantErr(t, r, "custom_rules", vault.CodeCount)
	r = mutate(t, func(m map[string]any) {
		m["self_nodes"] = many(MaxSelfNodes+1, func(int) any { return map[string]any{} })
	})
	wantErr(t, r, "self_nodes", vault.CodeCount)
	r = mutate(t, func(m map[string]any) {
		sec(m, "nezha")["vps_whitelist"] = many(MaxWhitelist+1, func(i int) any { return json.Number(string(rune('1' + i%9))) })
	})
	wantErr(t, r, "nezha.vps_whitelist", vault.CodeCount)
}

func TestStoreSaveLoadAndSchemaUnsupported(t *testing.T) {
	dir := t.TempDir()
	r := Validate(decode(t, fullDoc()), refs)
	if err := Save(dir, r.Doc, 3); err != nil {
		t.Fatal(err)
	}
	l, err := Load(dir, refs)
	if err != nil || !l.Present || !l.Valid || l.Revision != 3 || len(l.SHA256) != 64 {
		t.Fatalf("load: %v %+v", err, l.Errors)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(Path(dir)); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode())
		}
	}
	os.WriteFile(Path(dir), []byte(`{"schema_version": 2, "revision": 9}`), 0o600)
	if _, err := Load(dir, refs); err != ErrSchemaUnsupported {
		t.Fatalf("schema 2: %v", err)
	}
	os.WriteFile(Path(dir), []byte(`{"a":1} {"b":2}`), 0o600)
	if _, err := Load(dir, refs); err != ErrCorrupt {
		t.Fatalf("trailing data: %v", err)
	}
	if l, err := Load(filepath.Join(dir, "absent"), refs); err != nil || l.Present || !l.Valid {
		t.Fatalf("missing intent: %v", err)
	}
}

func TestEncodeRejectsOversizeDocument(t *testing.T) {
	doc := map[string]any{"pad": strings.Repeat("x", MaxFileBytes)}
	if _, err := Encode(doc, 1); err != ErrTooLarge {
		t.Fatalf("oversize: %v", err)
	}
}

func TestMigrateColdBackupRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(Path(dir), []byte(`{"schema_version":0}`), 0o600)
	os.WriteFile(vault.Path(dir), []byte("schema_version: 1\n"), 0o600)
	Migrations[0] = func(m map[string]any) (map[string]any, error) { m["migrated"] = true; return m, nil }
	t.Cleanup(func() { delete(Migrations, 0) })
	out, err := Migrate(dir, map[string]any{}, 0)
	if err != nil || out["migrated"] != true {
		t.Fatalf("migrate: %v", err)
	}
	for _, name := range []string{FileName, vault.FileName} {
		b, err := os.ReadFile(filepath.Join(dir, name+".v0.bak"))
		orig, _ := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(b) != string(orig) {
			t.Fatalf("cold backup of %s missing or different", name)
		}
	}
	if _, err := Migrate(dir, nil, 2); err != ErrSchemaUnsupported {
		t.Fatalf("future schema: %v", err)
	}
	if doc, err := Migrate(dir, map[string]any{"x": 1}, SchemaVersion); err != nil || doc["x"] != 1 {
		t.Fatal("current schema must not migrate")
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir2 := t.TempDir()
	os.WriteFile(filepath.Join(dir2, "real"), []byte("{}"), 0o600)
	if err := os.Symlink(filepath.Join(dir2, "real"), Path(dir2)); err != nil {
		t.Skip("symlink unsupported")
	}
	if err := ColdBackup(dir2, 0); err == nil {
		t.Fatal("cold backup must refuse a symlinked source")
	}
	if _, err := os.Lstat(Path(dir2) + ".v0.bak"); !os.IsNotExist(err) {
		t.Fatal("no backup may be written from a symlink")
	}
}

func TestProtocolRegistryAndCapabilities(t *testing.T) {
	names := []string{}
	for _, p := range Protocols() {
		names = append(names, p.Name())
	}
	if strings.Join(names, ",") != strings.Join(ListenerProtocols, ",") {
		t.Fatalf("registry %v != listener protocols", names)
	}
	for _, p := range Protocols() {
		if p.PublicOK() != publicProtocols[p.Name()] || p.NeedsCert() != certProtocols[p.Name()] {
			t.Errorf("%s: registry disagrees with listener rules", p.Name())
		}
	}
	if a, _ := Protocol("anytls"); a.MinCore() != "v1.19.34" {
		t.Fatal("anytls minimum core")
	}
	if v, _ := Protocol("vless-reality"); strings.Join(v.PrivateFields(), ",") != "private_key" {
		t.Fatal("reality private field")
	}
	if _, ok := Protocol("http"); ok {
		t.Fatal("unknown protocol found")
	}
	var caps map[string]any
	if err := json.Unmarshal(Capabilities(), &caps); err != nil {
		t.Fatal(err)
	}
	feat := caps["features"].(map[string]any)
	for _, k := range []string{} { // T-C V2-3: v4_compiler, inbound_export moved to the true check below  // T-C V2-4: nezha_pull moved to the true check below  // T-C V2-5: vps_deploy moved to the true check below
		if feat[k] != false {
			t.Errorf("feature %s must be off in this stage", k)
		}
	}
	if feat["v4_compiler"] != true || feat["inbound_export"] != true { // T-C V2-3
		t.Errorf("v4_compiler and inbound_export must be on")
	}
	if feat["nezha_pull"] != true { // T-C V2-4
		t.Errorf("nezha_pull must be on")
	}
	if feat["vps_deploy"] != true { // T-C V2-5
		t.Errorf("vps_deploy must be on")
	}
	b, _ := json.Marshal(map[string]any{"c": caps, "e": Enums()})
	if strings.Contains(string(b), "://") {
		t.Fatal("capabilities must not carry URLs")
	}
}

func TestImportV3MapsSubscriptionsNodesAndDomains(t *testing.T) {
	in := V3Input{
		Primary: "https" + "://p.example.invalid/s", Backups: []V3Backup{{Name: "Backup One", URL: "https" + "://b.example.invalid/s"}},
		Nodes: []map[string]string{
			{"type": "vless", "name": "LAX", "region": "US", "server": "198.51.100.1", "port": "443", "uuid": "11111111-2222-4333-" + "8444-555555555555",
				"public_key": strings.Repeat("A", 43), "short_id": "01", "sni": "www.example.invalid", "relay_group": "x"},
			{"type": "anytls", "name": "lax", "region": "JP", "server": "a.example.invalid", "port": "8443", "password": "pw"},
		},
		PersonalDomains: []string{"me.example.invalid"},
		Present:         map[string]bool{"gist.token": true, "controller_secret": true},
	}
	im := ImportV3(in)
	if len(im.Errors) != 0 {
		t.Fatalf("errors: %v", im.Errors)
	}
	st := vault.New()
	for _, c := range im.Creds {
		st.Put(c.Ref, c.Cred, "t")
	}
	r := Validate(im.Doc, st)
	if len(r.Errors) != 0 {
		t.Fatalf("imported doc invalid: %v", r.Errors)
	}
	a := item(r.Doc, "airports", 1)
	if a["id"] != "backup_one" || a["priority"] != 2 || a["role"] != "standard" {
		t.Fatalf("backup mapping: %v", a)
	}
	n0, n1 := item(r.Doc, "self_nodes", 0), item(r.Doc, "self_nodes", 1)
	if n0["mode"] != "relay" || n1["mode"] != "direct" || n0["id"] == n1["id"] {
		t.Fatalf("node mapping: %v %v", n0, n1)
	}
	if r.Doc["personal_ref"] != "personal_domains" || len(im.Creds) != 5 {
		t.Fatalf("creds: %d", len(im.Creds))
	}
	b, _ := json.Marshal(r.Doc)
	if strings.Contains(string(b), "example.invalid") || strings.Contains(string(b), "198.51.100.1") {
		t.Fatal("imported intent carries credential content")
	}
}

func TestImportV3ReportsInvalidOrMissingInput(t *testing.T) {
	im := ImportV3(V3Input{})
	if len(im.Errors) == 0 || im.Errors[0].Path != "subscriptions.primary" {
		t.Fatalf("empty input: %v", im.Errors)
	}
	im = ImportV3(V3Input{Primary: "http" + "://CANARY.invalid", Nodes: []map[string]string{{"type": "vmess", "region": "US"}, {"region": "CN"}}})
	b, _ := json.Marshal(im.Errors)
	if strings.Contains(string(b), "CANARY") || len(im.Errors) != 3 {
		t.Fatalf("errors: %s", b)
	}
}

func TestUniqueIDNormalizesAndDeduplicates(t *testing.T) {
	used := map[string]bool{}
	got := []string{uniqueID("Backup One", "sub", used), uniqueID("backup-one", "sub", used), uniqueID("123", "node", used),
		uniqueID("", "sub", used), uniqueID("a-very-long-name-exceeding", "sub", used)}
	for _, id := range got {
		if !reID.MatchString(id) || len(id) > 12 {
			t.Errorf("bad id %q", id)
		}
	}
	if got[0] == got[1] {
		t.Fatal("duplicate id")
	}
}

// v1.5.0 PR A Tier 1: general.smart_core is optional ("on" | "off"), with no
// stored default, so existing intents normalise byte-identically.
func TestGeneralSmartCore(t *testing.T) {
	for _, v := range []any{"on", "off"} {
		if r := mutate(t, func(m map[string]any) { sec(m, "general")["smart_core"] = v }); len(r.Errors) != 0 {
			t.Fatalf("%v rejected: %v", v, r.Errors)
		}
	}
	for _, v := range []any{"auto", true, 1, nil} {
		if r := mutate(t, func(m map[string]any) { sec(m, "general")["smart_core"] = v }); len(r.Errors) == 0 {
			t.Fatalf("%v accepted", v)
		}
	}
	r := mutate(t, func(m map[string]any) {})
	if g, _ := r.Doc["general"].(map[string]any); g == nil || g["smart_core"] != nil {
		t.Fatalf("absent smart_core must stay absent: %v", r.Doc["general"])
	}
}
