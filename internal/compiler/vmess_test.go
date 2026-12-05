// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v1.6.0 PR V: vmess self-hosted relay nodes compile to Mihomo vmess
// (AEAD, alterId 0) with http / ws / tcp transport and the dialer-proxy of
// the relay; tls=false is not a tls_bypass for vmess.

func vmessMode(t *testing.T, fields map[string]string) Mode {
	t.Helper()
	dir := t.TempDir()
	st := fixtureStore(t)
	if err := st.Put("node_vm", vault.Cred{Type: vault.TypeNode, Fields: fields}, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Save(dir, st); err != nil {
		t.Fatal(err)
	}
	d := fixtureDoc()
	d["self_nodes"] = append(d["self_nodes"].([]any), map[string]any{"id": "vm1", "region": "US", "node_ref": "node_vm", "mode": "relay", "via": map[string]any{"role": "standard"}})
	d["self_pools"] = append(d["self_pools"].([]any), map[string]any{"id": "land", "members": []any{"vm1"}})
	d["sensitive"] = map[string]any{"ai": map[string]any{"pools": []any{"land"}, "fail_closed": false, "fallback": "PROXY"},
		"hq_ip": map[string]any{"pools": []any{"land"}, "fail_closed": false, "fallback": "PROXY"}}
	res := intent.Validate(d, st)
	if len(res.Errors) > 0 {
		t.Fatalf("doc invalid: %v", res.Errors)
	}
	if err := intent.Save(dir, res.Doc, 1); err != nil {
		t.Fatal(err)
	}
	md := DetectMode(dir)
	if !md.V4() {
		t.Fatalf("mode %s %v", md.Kind, md.Errors)
	}
	return md
}

func TestVmessHTTPRelayCompiles(t *testing.T) {
	v := mustCompile(t, vmessMode(t, map[string]string{"protocol": "vmess", "server": "203.0.113.40", "port": "8080",
		"uuid": canaryUUID(), "network": "http", "path": "/v"}))
	text := string(v.text)
	want := "  - name: \"US-Self-Relay-vm1\"\n    type: vmess\n    server: \"203.0.113.40\"\n    port: 8080\n    uuid: \"" + canaryUUID() + "\"\n" +
		"    alterId: 0\n    cipher: auto\n    udp: true\n    network: http\n    http-opts:\n      method: \"GET\"\n      path: [\"/v\"]\n    dialer-proxy: \"🚀 标准前置\"\n"
	if !strings.Contains(text, want) {
		t.Fatalf("vmess block missing:\n%s", text[strings.Index(text, "proxies:"):strings.Index(text, "proxy-providers:")])
	}
	for _, f := range v.Findings() {
		if f.Code == "tls_bypass" {
			t.Fatal("vmess tls=false must not be a tls_bypass")
		}
	}
	if !strings.Contains(text, "\"🤖 AI专用\"") || !strings.Contains(text, "pool-land") && !strings.Contains(text, poolGroupPrefix+"land") {
		t.Fatal("AI group / land pool missing")
	}
}

func TestVmessWSTLSCompiles(t *testing.T) {
	v := mustCompile(t, vmessMode(t, map[string]string{"protocol": "vmess", "server": "edge.example.net", "port": "443",
		"uuid": canaryUUID(), "network": "ws", "path": "/w", "host": "edge.example.net", "tls": "true", "sni": "edge.example.net", "cipher": "aes-128-gcm"}))
	text := string(v.text)
	for _, w := range []string{"    cipher: aes-128-gcm\n", "    tls: true\n    servername: \"edge.example.net\"\n", "    network: ws\n    ws-opts:\n      path: \"/w\"\n      headers:\n        Host: \"edge.example.net\"\n"} {
		if !strings.Contains(text, w) {
			t.Fatalf("missing %q", w)
		}
	}
	if strings.Contains(text, "skip-cert-verify") {
		t.Fatal("never skip-cert-verify")
	}
}
