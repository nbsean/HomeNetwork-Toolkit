package intent

import (
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// T-C V2-3: Reality camouflage fields and the split inbound/outbound core
// minimums. Synthetic values only.

func realityDoc(m map[string]any) map[string]any {
	l := sec(m, "inbound")["listeners"].([]any)[1].(map[string]any)
	l["protocol"], l["mode"], l["listen"] = "vless-reality", "public", "0.0.0.0"
	delete(l, "cert_ref")
	return l
}

func TestRealityFieldsAcceptedAndNormalized(t *testing.T) {
	r := mutate(t, func(m map[string]any) {
		l := realityDoc(m)
		l["reality_dest"] = "WWW.Example.com:443"
		l["reality_server_names"] = []any{"www.example.com", "cdn.example.com"}
	})
	if len(r.Errors) != 0 {
		t.Fatalf("errors: %v", r.Errors)
	}
	l := sec(r.Doc, "inbound")["listeners"].([]any)[1].(map[string]any)
	if l["reality_dest"] != "www.example.com:443" || len(l["reality_server_names"].([]any)) != 2 {
		t.Fatalf("normalized: %v", l)
	}
	if r := mutate(t, func(m map[string]any) { realityDoc(m) }); len(r.Errors) != 0 {
		t.Fatalf("defaults must apply when omitted: %v", r.Errors)
	}
}

func TestRealityFieldsRejectInvalidTargets(t *testing.T) {
	const p = "inbound.listeners[1]."
	cases := []struct {
		dest  any
		names any
		path  string
		code  string
	}{
		{dest: "203.0.113.1:443", path: p + "reality_dest", code: vault.CodePattern},
		{dest: "[2001:db8::1]:443", path: p + "reality_dest", code: vault.CodePattern},
		{dest: "localhost:443", path: p + "reality_dest", code: vault.CodePattern},
		{dest: "intranet:443", path: p + "reality_dest", code: vault.CodePattern},
		{dest: "nas.local:443", path: p + "reality_dest", code: vault.CodePattern},
		{dest: "printer.lan:443", path: p + "reality_dest", code: vault.CodePattern},
		{dest: "box.home.arpa:443", path: p + "reality_dest", code: vault.CodePattern},
		{dest: "www.example.com", path: p + "reality_dest", code: vault.CodePattern},
		{dest: "www.example.com:0", path: p + "reality_dest", code: vault.CodePattern},
		{dest: "www.example.com:70000", path: p + "reality_dest", code: vault.CodePattern},
		{dest: "https" + "://www.example.com:443", path: p + "reality_dest", code: vault.CodeSensitive},
		{names: []any{}, path: p + "reality_server_names", code: vault.CodeCount},
		{names: []any{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}, path: p + "reality_server_names", code: vault.CodeCount},
		{names: []any{"192.0.2.1"}, path: p + "reality_server_names[0]", code: vault.CodePattern},
		{names: []any{"ok.example.com", "single"}, path: p + "reality_server_names[1]", code: vault.CodePattern},
		{names: []any{"x.internal"}, path: p + "reality_server_names[0]", code: vault.CodePattern},
		{names: "www.example.com", path: p + "reality_server_names", code: vault.CodeType},
	}
	for _, c := range cases {
		r := mutate(t, func(m map[string]any) {
			l := realityDoc(m)
			if c.dest != nil {
				l["reality_dest"] = c.dest
			}
			if c.names != nil {
				l["reality_server_names"] = c.names
			}
		})
		wantErr(t, r, c.path, c.code)
	}
}

func TestRealityFieldsConflictOnOtherProtocols(t *testing.T) {
	for _, key := range []string{"reality_dest", "reality_server_names"} {
		r := mutate(t, func(m map[string]any) {
			l := sec(m, "inbound")["listeners"].([]any)[1].(map[string]any) // trojan
			l[key] = map[string]any{"reality_dest": "www.example.com:443", "reality_server_names": []any{"www.example.com"}}[key]
		})
		wantErr(t, r, "inbound.listeners[1]."+key, vault.CodeConflict)
	}
}

func TestInboundAndOutboundCoreMinimums(t *testing.T) {
	want := map[string][2]string{"ss2022": {"v1.19.2", "v1.19.2"}, "anytls": {"v1.19.34", "v1.19.34"},
		"trojan": {"v1.19.2", "v1.19.3"}, "vless-reality": {"v1.19.2", "v1.19.2"}, "socks": {"v1.19.2", "v1.19.2"}, "mixed": {"v1.19.2", "v1.19.2"}}
	for name, w := range want {
		p, _ := Protocol(name)
		if p.MinCore() != w[0] || p.InboundMinCore() != w[1] {
			t.Errorf("%s: %s/%s", name, p.MinCore(), p.InboundMinCore())
		}
	}
	for _, c := range []struct {
		have, want string
		ok         bool
	}{{"v1.19.2", "v1.19.2", true}, {"v1.19.2", "v1.19.3", false}, {"v1.19.34", "v1.19.3", true}, {"v1.20.0", "v1.19.34", true},
		{"v1.19.10", "v1.19.9", true}, {"", "v1.19.2", false}, {"1.19.2", "v1.19.2", false}, {"v1.19", "v1.19.2", false}, {"v1.19.02", "v1.19.2", false}} {
		if CoreAtLeast(c.have, c.want) != c.ok {
			t.Errorf("CoreAtLeast(%q,%q) != %v", c.have, c.want, c.ok)
		}
	}
}
