package surface

import (
	"encoding/json"
	"strings"
	"testing"
)

// T-C V2-3: the guardOutput exemption registry (in process, all
// platforms). Synthetic values only.

func TestGuardExemptionOnlyForRegisteredPaths(t *testing.T) {
	if len(exemptPaths) != 2 || exemptPaths["inbound_rotate"] != "one_time_client" || exemptPaths["inbound_export"] != "export_bundle" {
		t.Fatalf("exempt registry %v", exemptPaths)
	}
	cred := map[string]any{"password": "SynthClientPw-0001", "uri": "trojan" + "://SynthClientPw-0001@h.example.com:1"}
	if _, ok := guardMethod("inbound_rotate", map[string]any{"one_time_client": cred}); !ok {
		t.Fatal("rotate exempt field refused")
	}
	if _, ok := guardMethod("inbound_export", map[string]any{"export_bundle": cred}); !ok {
		t.Fatal("export exempt field refused")
	}
	// Same field name under another method, or another field of an exempt
	// method, is guarded as usual.
	for _, c := range []struct {
		method string
		body   map[string]any
	}{
		{"inbound_export", map[string]any{"one_time_client": cred}},
		{"inbound_rotate", map[string]any{"export_bundle": cred}},
		{"secret_list", map[string]any{"one_time_client": cred}},
		{"inbound_rotate", map[string]any{"one_time_client": map[string]any{}, "export_path": cred["uri"]}},
	} {
		if _, ok := guardMethod(c.method, c.body); ok {
			t.Errorf("%s leaked %v", c.method, c.body)
		}
	}
}

func TestGuardExemptFieldRejectsPrivateKey(t *testing.T) {
	marker := "-----BEGIN " + "PRIVATE KEY-----"
	secret := "SYNTHserverRealityPrivKey0123456789abcdefghi"
	for _, body := range []map[string]any{
		{"export_bundle": map[string]any{"clash_node_yaml": marker + "\nAAAA"}},
		{"export_bundle": map[string]any{"client_json": map[string]any{"k": "x" + secret}}},
		{"export_bundle": map[string]any{"PRIVATE KEY": "x"}},
	} {
		body[exemptSecretsKey] = []string{secret}
		if _, ok := guardMethod("inbound_export", body); ok {
			t.Errorf("private key passed the exempt field: %v", body)
		}
	}
	out, ok := guardMethod("inbound_export", map[string]any{"export_bundle": map[string]any{"u": "x"}, exemptSecretsKey: []string{secret}})
	b, _ := json.Marshal(out)
	if !ok || strings.Contains(string(b), "server_secrets") {
		t.Fatalf("secret list must never be serialized: %v", out)
	}
}

func TestInboundSignaturesMatchWhitelist(t *testing.T) {
	sig := map[string]any{}
	addCfgSignatures(sig, cfgInboundMethods)
	for name, m := range cfgInboundMethods {
		s, ok := sig[name].(map[string]any)
		if !ok || len(s) != len(m.params) {
			t.Fatalf("%s signature", name)
		}
	}
	if !cfgInboundMethods["inbound_rotate"].write || cfgInboundMethods["inbound_export"].write {
		t.Fatal("rotate writes, export is read-only")
	}
}
