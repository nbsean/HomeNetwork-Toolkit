package compiler

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Synthetic fixtures only: every credential below is a canary that must
// never leave the generated config.

const (
	canaryURLHost = "canary-sub-host.example.net"
	canaryPass    = "CanaryPw-77x-never-echo"
	// synthPin is a synthetic hysteria2 certificate pin (no real certificate).
	synthPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func canaryUUID() string {
	return strings.Join([]string{"0a1b2c3d", "4e5f", "4a6b", "8c7d", "9e0f1a2b3c4d"}, "-")
}

func repoRoot(t *testing.T) string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}

func skeleton(t *testing.T) []byte {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "openclash", SkeletonName))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fixtureStore holds two subscriptions, two nodes and a domain list.
func fixtureStore(t *testing.T) *vault.Store {
	st := vault.New()
	put := func(ref string, c vault.Cred) {
		if err := st.Put(ref, c, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	put("sub_a_url", vault.Cred{Type: vault.TypeURL, Value: "https://" + canaryURLHost + "/a"})
	put("sub_b_url", vault.Cred{Type: vault.TypeURL, Value: "https://" + canaryURLHost + "/b"})
	put("node_hk", vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "vless-reality", "server": "203.0.113.10", "port": "443",
		"uuid": canaryUUID(), "sni": "www.example.com", "public_key": strings.Repeat("A", 43), "short_id": "ab12"}})
	// node_hk_old (v2.2.0): the same Reality node for a very old server (mlkem
	// off: no X25519MLKEM768 key share, base core), only in the core fixtures.
	put("node_hk_old", vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "vless-reality", "server": "203.0.113.10", "port": "443",
		"uuid": canaryUUID(), "sni": "www.example.com", "public_key": strings.Repeat("A", 43), "short_id": "ab12", "mlkem": "off"}})
	put("node_us", vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "anytls", "server": "203.0.113.20", "port": "8443",
		"password": canaryPass, "sni": "www.example.org"}})
	// node_hy2 is only referenced by the core-check fixtures (baseOnly).
	put("node_hy2", vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "hysteria2", "server": "203.0.113.30", "port": "8443",
		"password": "SynthHy2Pw-0001", "fingerprint": synthPin, "sni": "www.example.net", "up": "50", "down": "200"}})
	// node_ws / node_xh (v1.3 B2): vless-ws-tls behind a CDN, only
	// referenced by wstlsDoc (unreferenced credentials never reach the text).
	for ref, tr := range map[string]string{"node_ws": "ws", "node_xh": "xhttp"} {
		put(ref, vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "vless-ws-tls", "server": "edge.example.net", "port": "443",
			"uuid": canaryUUID(), "host": "edge.example.net", "path": "/edge-a1", "transport": tr}})
	}
	// node_ca (v1.3 B3): the ws node plus the optional CA pin ca_sha256.
	put("node_ca", vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "vless-ws-tls", "server": "edge.example.net", "port": "443",
		"uuid": canaryUUID(), "host": "edge.example.net", "path": "/edge-a1", "transport": "ws", "ca_sha256": synthPin}})
	// node_any_ca (v1.3 B3b carry): an anytls node with ca_sha256 and no
	// sni (the checked name is server), only referenced by TestEmitAnyTLSCAFingerprint.
	put("node_any_ca", vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "anytls", "server": "edge.example.net", "port": "443",
		"password": canaryPass, "fingerprint": "chrome", "ca_sha256": synthPin}})
	put("personal", vault.Cred{Type: vault.TypeDomainList, Value: "home.example\n+.lab.example"})
	return st
}

// fixtureDoc is a two-subscription intent with a direct and a relay node.
func fixtureDoc() map[string]any {
	return map[string]any{
		"schema_version": 1,
		"airports": []any{
			map[string]any{"id": "a", "role": "standard", "priority": 1, "subscription_ref": "sub_a_url"},
			map[string]any{"id": "b", "role": "low_cost", "priority": 2, "subscription_ref": "sub_b_url"},
		},
		"self_nodes": []any{
			map[string]any{"id": "hk1", "region": "HK", "node_ref": "node_hk", "mode": "direct", "via": nil},
			map[string]any{"id": "us1", "region": "US", "node_ref": "node_us", "mode": "relay", "via": map[string]any{"role": "standard"}},
		},
		"self_pools": []any{
			map[string]any{"id": "main", "members": []any{"hk1", "us1"}},
			map[string]any{"id": "ai", "members": []any{"us1"}},
		},
		"general":   map[string]any{"default_landing_pool": "main", "low_cost_pool": nil},
		"sensitive": map[string]any{"ai": map[string]any{"pools": []any{"ai"}, "fail_closed": true}, "hq_ip": map[string]any{"pools": []any{"main"}}},
		"custom_rules": []any{
			map[string]any{"type": "DOMAIN-SUFFIX", "value": "ctl.example.com", "target": "DIRECT"},
			map[string]any{"type": "DOMAIN", "value": "x.example.com", "target": "pool:main"},
		},
		"tunnels":      []any{map[string]any{"id": "wg", "cidrs": []any{"10.8.0.0/24"}, "fake_ip_filter": []any{"+.wg.example"}}},
		"personal_ref": "personal",
		"inbound":      map[string]any{"enabled": false, "lan_allow": []any{}, "listeners": []any{}},
	}
}

// writeFixture writes intent.json + secrets.yaml into a fresh dir.
func writeFixture(t *testing.T, doc map[string]any) string {
	dir := t.TempDir()
	st := fixtureStore(t)
	if err := vault.Save(dir, st); err != nil {
		t.Fatal(err)
	}
	res := intent.Validate(doc, st)
	if len(res.Errors) > 0 {
		t.Fatalf("fixture invalid: %v", res.Errors)
	}
	if err := intent.Save(dir, res.Doc, 1); err != nil {
		t.Fatal(err)
	}
	return dir
}

func mustV4(t *testing.T, doc map[string]any) Mode {
	md := DetectMode(writeFixture(t, doc))
	if !md.V4() {
		t.Fatalf("mode = %s (%v)", md.Kind, md.Errors)
	}
	return md
}

func mustCompile(t *testing.T, md Mode) Validated {
	v, err := Compile(md, skeleton(t))
	if err != nil {
		if ce, ok := err.(*CompileError); ok {
			t.Fatalf("compile: %v", ce.Findings)
		}
		t.Fatal(err)
	}
	return v
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	ce, ok := err.(*CompileError)
	if !ok {
		t.Fatalf("want CompileError with %s, got %v", code, err)
	}
	for _, f := range ce.Findings {
		if f.Code == code {
			return
		}
	}
	t.Fatalf("want %s in %v", code, ce.Findings)
}

func codesOf(fs []Finding) map[string]bool {
	out := map[string]bool{}
	for _, f := range fs {
		out[f.Code] = true
	}
	return out
}
