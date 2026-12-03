// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// wstlsDoc is the base-core fixture plus one vless-ws-tls self node (v1.3
// B2) over transport tr ("ws" or "xhttp").
func wstlsDoc(tr string) map[string]any {
	doc := fixtureDoc()
	baseOnly(doc)
	ref := map[string]string{"ws": "node_ws", "xhttp": "node_xh"}[tr]
	doc["self_nodes"] = append(doc["self_nodes"].([]any), map[string]any{"id": "cdn1", "region": "JP", "node_ref": ref, "mode": "direct", "via": nil})
	pools := doc["self_pools"].([]any)
	pools[0].(map[string]any)["members"] = []any{"hk1", "hy1", "cdn1"}
	return doc
}

// proxyBlock is the emitted proxies entry named name.
func proxyBlock(t *testing.T, text, name string) string {
	t.Helper()
	i := strings.Index(text, "  - name: \""+name+"\"\n")
	if i < 0 {
		t.Fatalf("no proxy %s", name)
	}
	end := strings.Index(text[i+1:], "\n  - ")
	if j := strings.Index(text[i:], "\nproxy-"); end < 0 || (j >= 0 && j < end) {
		end = j - 1
	}
	return text[i : i+end+2]
}

// Mihomo keys verified against MetaCubeX/mihomo adapter/outbound/vless.go
// and vmess.go WSOptions at v1.19.2 and v1.19.34: type, server, port, uuid,
// network, tls, udp, servername, client-fingerprint, ws-opts{path,
// headers{Host}}; xhttp-opts{path, host} exists from v1.19.22 only.
func TestEmitVLESSWSTLS(t *testing.T) {
	text := string(mustCompile(t, mustV4(t, wstlsDoc("ws"))).text)
	want := "  - name: \"JP-Self-Direct-cdn1\"\n    type: vless\n    server: \"edge.example.net\"\n    port: 443\n    uuid: \"" + canaryUUID() + "\"\n" +
		"    network: ws\n    tls: true\n    udp: true\n    servername: \"edge.example.net\"\n    client-fingerprint: \"chrome\"\n" +
		"    ws-opts:\n      path: \"/edge-a1\"\n      headers:\n        Host: \"edge.example.net\"\n"
	if got := proxyBlock(t, text, "JP-Self-Direct-cdn1"); got != want {
		t.Fatalf("ws proxy:\n%s\nwant:\n%s", got, want)
	}
	for _, bad := range []string{"skip-cert-verify", "insecure", "xhttp"} {
		if strings.Contains(text, bad) {
			t.Fatalf("output carries %s", bad)
		}
	}
	// ws is a base-core transport: accepted for a v1.19.2 core
	if _, err := CompileEnv(mustV4(t, wstlsDoc("ws")), skeleton(t), Env{CoreChecked: true, Core: "v1.19.2"}); err != nil {
		t.Fatalf("ws on v1.19.2: %v", ErrFindings(err))
	}

	xt := string(mustCompile(t, mustV4(t, wstlsDoc("xhttp"))).text)
	if got := proxyBlock(t, xt, "JP-Self-Direct-cdn1"); !strings.HasSuffix(got, "    network: xhttp\n    tls: true\n    udp: true\n    servername: \"edge.example.net\"\n"+
		"    client-fingerprint: \"chrome\"\n    xhttp-opts:\n      path: \"/edge-a1\"\n      host: \"edge.example.net\"\n") {
		t.Fatalf("xhttp proxy:\n%s", got)
	}
	// xhttp is gated: refused for v1.19.2 / v1.19.21, accepted from v1.19.34
	for core, ok := range map[string]bool{"v1.19.2": false, "v1.19.21": false, "v1.19.33": false, "v1.19.34": true} {
		_, err := CompileEnv(mustV4(t, wstlsDoc("xhttp")), skeleton(t), Env{CoreChecked: true, Core: core})
		if (err == nil) != ok {
			t.Fatalf("xhttp on %s: %v", core, err)
		}
		if err != nil && !codesOf(ErrFindings(err))["outbound_core_version"] {
			t.Fatalf("xhttp on %s: %v", core, ErrFindings(err))
		}
	}
	if need, code := CoreRequirement(mustV4(t, wstlsDoc("xhttp"))); need != XHTTPMinCore || code != "outbound_core_version" {
		t.Fatalf("xhttp requirement %s %s", need, code)
	}
}

// Audit rule tls_bypass (v1.3 B2): a re-parsed proxy with skip-cert-verify
// true, or a ws / xhttp vless proxy without tls: true, fails I-5 / audit.
func TestAuditTLSBypass(t *testing.T) {
	text := string(mustCompile(t, mustV4(t, wstlsDoc("ws"))).text)
	for name, mut := range map[string]func(string) string{
		"no tls": func(s string) string {
			return strings.Replace(s, "    network: ws\n    tls: true\n", "    network: ws\n    tls: false\n", 1)
		},
		"skip": func(s string) string {
			return strings.Replace(s, "    network: ws\n", "    network: ws\n    skip-cert-verify: true\n", 1)
		},
		"tls gone": func(s string) string {
			return strings.Replace(s, "    network: ws\n    tls: true\n", "    network: ws\n", 1)
		},
	} {
		root, err := policy.ParseBoundedYAML([]byte(mut(text)), policy.MaxRuntimePolicyBytes, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		m, ok := modelFromYAML(root)
		if !ok {
			t.Fatalf("%s: reparse", name)
		}
		got := false
		for _, f := range checkModel(m, expect{}, "") {
			got = got || f.Code == "tls_bypass" && f.Path == "proxies.JP-Self-Direct-cdn1" && f.Severity == sevFail
		}
		if !got {
			t.Fatalf("%s: no tls_bypass finding", name)
		}
	}
	root, _ := policy.ParseBoundedYAML([]byte(text), policy.MaxRuntimePolicyBytes, 0)
	m, _ := modelFromYAML(root)
	for _, f := range checkModel(m, expect{}, "") {
		if f.Code == "tls_bypass" {
			t.Fatalf("clean output flagged: %v", f)
		}
	}
}

// The emitter's indent table bounds every line() call (B1 review P2 4):
// the deepest indent used (8, ws-opts.headers.Host) is written in full and
// anything beyond it (or negative) panics instead of a short or bad line.
func TestEmitIndentBound(t *testing.T) {
	var e emitter
	e.line(maxIndent, "x")
	if maxIndent != 8 || e.b.String() != strings.Repeat(" ", maxIndent)+"x\n" {
		t.Fatalf("deepest indent %d", maxIndent)
	}
	for _, bad := range []int{maxIndent + 1, -1} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("indent %d did not panic", bad)
				}
			}()
			e.line(bad, "x")
		}()
	}
}
