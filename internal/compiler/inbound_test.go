package compiler

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/inbound"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// T-C V2-3: the inbound block of the v4 compiler. Synthetic credentials.

const synthCert = "-----BEGIN CERTIFICATE-----\nU1lOVEhDRVJU\n-----END CERTIFICATE-----\n"

func synthKey() string {
	return "-----BEGIN " + "PRIVATE KEY-----\nQ0FOQVJZU0VSVkVSS0VZYm9keTAwMQ==\n-----END " + "PRIVATE KEY-----\n"
}

var testRouter = []netip.Prefix{netip.MustParsePrefix("192.168.1.1/32")}

// inboundMode builds a v4 mode with the given listeners (protocol list)
// on top of the shared fixture.
func inboundMode(t *testing.T, protos ...string) Mode {
	t.Helper()
	doc := fixtureDoc()
	var ls []any
	for i, p := range protos {
		l := map[string]any{"id": "l" + itoa(i), "mode": "public", "protocol": p, "listen": "0.0.0.0", "port": 20000 + i, "cred_ref": "cred_" + itoa(i)}
		if p == "trojan" || p == "anytls" {
			l["cert_ref"] = "cert"
		}
		if p == "socks" || p == "mixed" {
			l["mode"], l["listen"] = "local", "127.0.0.1"
		}
		if i == 1 {
			l["route_mode"] = "home_direct"
		}
		ls = append(ls, l)
	}
	doc["inbound"] = map[string]any{"enabled": true, "lan_allow": []any{"192.168.1.0/24"}, "listeners": ls}
	dir := t.TempDir()
	st := fixtureStore(t)
	st.Put("cert", vault.Cred{Type: vault.TypePEMPair, Fields: map[string]string{"cert": synthCert, "key": synthKey()}}, "t")
	for i, p := range protos {
		f, err := inbound.Generate(p, "")
		if err != nil {
			t.Fatal(err)
		}
		st.Put("cred_"+itoa(i), vault.Cred{Type: vault.TypeInboundCred, Fields: f}, "t")
	}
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
	md := DetectMode(dir)
	if !md.V4() {
		t.Fatalf("mode %s", md.Kind)
	}
	return md
}

func TestCompileWithoutListenersIsByteIdentical(t *testing.T) {
	// Digests recorded on dev (68062ff) before this change, re-recorded for
	// the FW2 F3 provider User-Agent header (with the header lines removed
	// the text still hashes to e10eb50d... / 8f81de24..., T-C).
	// Re-recorded for PR-DNS (homenet 1.0.0-13, T-C): with the dns tail
	// put back to the 1.0.0-12 skeleton text (respect-rules true, the
	// static nameserver keys), the provider path put back to
	// ./sec_providers/ (P2-5) and the skeleton header comment line put back,
	// the text hashes to the previous ea35d8fc... / ff0c2cf6..., so nothing
	// else changed.
	// Re-recorded for E2 (homenet 1.0.0-20, T-C): rule 0 quicReject is the
	// only change; with that one rules line removed the text still hashes to
	// the 1.0.0-19 digests in prev.
	// Re-recorded for B1 (homenet 1.0.0-21, T-C): the B1 change classes are
	// undone by b1Normalize (antiavalanche_test.go) and the result is pinned
	// in norm. norm was recorded when B1 had only added timeout and
	// max-failed-times; with those two lines removed that text hashed to the
	// 1.0.0-20 digests 63b33b83... / 747f54d9... (whose quicReject chain is
	// above), so the staggered intervals and the region-group pruning are
	// the only other changes.
	// v1.6.0: + `proxy: DIRECT` per subscription provider (cold-start fix);
	// with that line removed the text still hashes to the previous pins
	// a09ded20... / dcf28d17....
	// v2.1.0: + the download group and the inner download rule; v2.1.1: the
	// rule set host is the jsDelivr mirror. With both reverted (withoutV21)
	// the text still hashes to the v2.0.0 pins (prev).
	prev := []string{"22beecd7da38a91c79f70386e3e5c25b84d4b9e26e396d3a89e7513e1eeb5017", "55ef2e25e2b0dea4404eaebf0321de2a6bd344f36928d0decf374e5dd8e02d62"}
	// v2.2.0: + one reality-opts line (support-x25519mlkem768): want are the
	// v2.1.x pins of the text without it, v22 the pins of the full text.
	want := []string{"e03bfa4bd3274bc19a4e6a6843bc589344407fb907fd6369c30ccf1ed7c19949", "f622912c1413d657dd80415489dab1df8f61b45bf46fbbc69b4e4b80cf4552fa"}
	v22 := mlkemPins()
	norm := []string{"7bd9c8be6ccb9090705fc5f2504261127818a58e044150d377fa5038605adb6e", "4d5bd1397698b5a96c0c7f492638927e6c9d44745a921724ad0e0a24ccb12287"}
	for i, mod := range []func(map[string]any){
		func(map[string]any) {},
		func(d map[string]any) { d["general"] = map[string]any{"rule_profile": "minimal", "ipv6": false} },
	} {
		doc := fixtureDoc()
		mod(doc)
		md := mustV4(t, doc)
		for _, env := range []Env{{}, {RouterAddrs: testRouter, CoreChecked: true, Core: "v1.19.34"}} {
			v, err := CompileEnv(md, skeleton(t), env)
			if err == nil {
				v.text = []byte(withoutRejectGuard(t, string(v.text)))
			}
			if err != nil || sha256Hex(v.text) != v22[i] {
				t.Fatalf("case %d: v4 output changed without listeners (%v)", i, err)
			}
			if sha256Hex([]byte(withoutMLKEM(string(v.text)))) != want[i] {
				t.Fatalf("case %d: more than the v2.2.0 ML-KEM line changed", i)
			}
			if sha256Hex([]byte(withoutV21(withoutMLKEM(string(v.text))))) != prev[i] {
				t.Fatalf("case %d: more than the v2.1.0 download group changed", i)
			}
			if sha256Hex([]byte(b1Normalize(t, withoutV21(withoutMLKEM(string(v.text))), 300))) != norm[i] {
				t.Fatalf("case %d: more than the B1 change classes changed", i)
			}
		}
	}
	// inbound.enabled=false with listeners present is also listener-free.
	md := inboundMode(t, "ss2022")
	md.Intent.Doc["inbound"].(map[string]any)["enabled"] = false
	v, err := CompileEnv(md, skeleton(t), Env{})
	if err != nil || strings.Contains(string(v.text), "listeners:") {
		t.Fatalf("disabled inbound emitted a block: %v", err)
	}
}

func TestCompileWithListenersPassesI5AndIsolates(t *testing.T) {
	md := inboundMode(t, "ss2022", "vless-reality", "trojan")
	v, err := CompileEnv(md, skeleton(t), Env{RouterAddrs: testRouter})
	if err != nil {
		t.Fatalf("compile: %v", ErrFindings(err))
	}
	text := string(v.text)
	if strings.Count(text, "\n    proxy:") != strings.Count(text, "\n    proxy: DIRECT\n") || strings.Count(text, `rule: "hn_in_`) != 3 { // v1.6.0: only providers carry proxy (DIRECT)
		t.Fatalf("listener routing:\n%s", text)
	}
	root, err := policy.ParseBoundedYAML(v.text, policy.MaxRuntimePolicyBytes, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := modelFromYAML(root)
	if !ok || len(m.listeners) != 3 || len(m.subRules) != 3 {
		t.Fatalf("reparse: %v %d %d", ok, len(m.listeners), len(m.subRules))
	}
	split, home := m.subRules["hn_in_l0"], m.subRules["hn_in_l1"]
	if split[0] != "IP-CIDR,192.168.1.1/32,REJECT" || split[len(split)-1] != "MATCH,NO-MATCH" ||
		strings.Join(split[len(split)-len(m.rules):], "\n") != strings.Join(m.rules, "\n") {
		t.Fatal("split_isolated must be prefix + full main rules")
	}
	if home[len(home)-1] != "MATCH,DIRECT" {
		t.Fatal("home_direct tail")
	}
	if !strings.Contains(text, `dest: "www.apple.com:443"`) || !strings.Contains(text, `- "www.apple.com"`) {
		t.Fatal("reality defaults not applied")
	}
}

func TestCompileRefusesListenerWithoutRouterAddrs(t *testing.T) {
	md := inboundMode(t, "ss2022")
	_, err := Compile(md, skeleton(t))
	wantCode(t, err, "inbound_router_addrs")
	_, err = CompileEnv(md, skeleton(t), Env{RouterAddrs: nil, CoreChecked: true, Core: "v1.19.34"})
	wantCode(t, err, "inbound_router_addrs")
}

func TestCompileRefusesMissingCertRef(t *testing.T) {
	md := inboundMode(t, "trojan")
	l := md.Intent.Doc["inbound"].(map[string]any)["listeners"].([]any)[0].(map[string]any)
	l["cert_ref"] = "absent"
	_, err := CompileEnv(md, skeleton(t), Env{RouterAddrs: testRouter})
	wantCode(t, err, "inbound_cert")
}

func TestListenerProxyKeyRejected(t *testing.T) {
	md := inboundMode(t, "ss2022")
	v, err := CompileEnv(md, skeleton(t), Env{RouterAddrs: testRouter})
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(v.text), `    rule: "hn_in_l0"`, `    rule: "hn_in_l0"`+"\n    proxy: \"DIRECT\"", 1)
	fs := recheckSubs([]byte(bad), newPlan(md.Intent.Doc).expectOf(), nil, nil)
	if !codesOf(fs)["i5_inbound_proxy_key"] {
		t.Fatalf("proxy: not caught: %v", fs)
	}
	broken := strings.Replace(string(v.text), `    - "IP-CIDR,127.0.0.0/8,REJECT"`, `    - "IP-CIDR,127.0.0.0/8,REJECT,no-resolve"`, 1)
	if fs := recheckSubs([]byte(broken), newPlan(md.Intent.Doc).expectOf(), nil, nil); !codesOf(fs)["i5_inbound_isolation"] {
		t.Fatalf("isolation tamper not caught: %v", fs)
	}
}

func TestCoreGateInboundAndOutbound(t *testing.T) {
	ok := func(md Mode, core string, want bool) {
		t.Helper()
		env := Env{RouterAddrs: testRouter, CoreChecked: true, Core: core}
		_, err := CompileEnv(md, skeleton(t), env)
		if (err == nil) != want {
			t.Fatalf("core %q: want ok=%v, got %v", core, want, ErrFindings(err))
		}
	}
	// Fixture self nodes: vless-reality + anytls outbound (anytls needs v1.19.34).
	md := mustV4(t, fixtureDoc())
	ok(md, "v1.19.34", true)
	ok(md, "v1.19.3", false)
	_, err := CompileEnv(md, skeleton(t), Env{CoreChecked: true, Core: "v1.19.2"})
	wantCode(t, err, "outbound_core_version")
	_, err = CompileEnv(md, skeleton(t), Env{CoreChecked: true, Core: ""})
	wantCode(t, err, "outbound_core_version")
	// Only base-core protocols: an unreadable version does not refuse.
	doc := fixtureDoc()
	doc["self_nodes"] = []any{map[string]any{"id": "hk1", "region": "HK", "node_ref": "node_hk_old", "mode": "direct", "via": nil}} // v2.2.0: mlkem off = base core
	doc["self_pools"] = []any{map[string]any{"id": "main", "members": []any{"hk1"}}, map[string]any{"id": "ai", "members": []any{"hk1"}}}
	base := mustV4(t, doc)
	ok(base, "", true)
	ok(base, "v1.19.2", true)
	// trojan inbound needs v1.19.3; ss2022 / vless-reality inbound run on v1.19.2.
	tr := inboundMode(t, "trojan")
	tr.Intent.Doc["self_nodes"], tr.Intent.Doc["self_pools"] = base.Intent.Doc["self_nodes"], base.Intent.Doc["self_pools"]
	_, err = CompileEnv(tr, skeleton(t), Env{RouterAddrs: testRouter, CoreChecked: true, Core: "v1.19.2"})
	wantCode(t, err, "inbound_core_version")
	ok(tr, "v1.19.3", true)
	any := inboundMode(t, "anytls")
	any.Intent.Doc["self_nodes"], any.Intent.Doc["self_pools"] = base.Intent.Doc["self_nodes"], base.Intent.Doc["self_pools"]
	_, err = CompileEnv(any, skeleton(t), Env{RouterAddrs: testRouter, CoreChecked: true, Core: "v1.19.2"})
	wantCode(t, err, "inbound_core_version")
	ok(any, "v1.19.34", true)
}

// v2.2.0: an unreadable core version (Smart / alpha) accepts self nodes above
// the base core only when every such feature passed its -t probe (OutCaps);
// a readable old version is never rescued by a probe.
func TestCoreGateOutboundProbe(t *testing.T) {
	md := mustV4(t, fixtureDoc()) // vless-reality (ML-KEM) + anytls self nodes
	if fs := OutboundFeatures(md); strings.Join(fs, ",") != "anytls,mlkem" {
		t.Fatalf("features %v", fs)
	}
	for _, c := range []struct {
		name string
		env  Env
		want bool
	}{
		{"unreadable, not probed", Env{CoreChecked: true}, false},
		{"unreadable, probe ok", Env{CoreChecked: true, OutCaps: map[string]bool{"anytls": true, "mlkem": true}}, true},
		{"unreadable, one feature unprobed", Env{CoreChecked: true, OutCaps: map[string]bool{"anytls": true}}, false},
		{"unreadable, probe failed", Env{CoreChecked: true, OutCaps: map[string]bool{"anytls": false}}, false},
		{"unreadable, other feature probed", Env{CoreChecked: true, OutCaps: map[string]bool{"xhttp": true}}, false},
		{"old version never rescued", Env{CoreChecked: true, Core: "v1.19.3", OutCaps: map[string]bool{"anytls": true, "mlkem": true}}, false},
		{"version ok", Env{CoreChecked: true, Core: "v1.19.34"}, true},
	} {
		_, err := CompileEnv(md, skeleton(t), c.env)
		if (err == nil) != c.want {
			t.Fatalf("%s: want ok=%v, got %v", c.name, c.want, ErrFindings(err))
		}
	}
	// listeners above the base core still need their own inbound probe
	trm := inboundMode(t, "trojan") // fixture self nodes include anytls
	if fs := OutboundFeatures(trm); strings.Join(fs, ",") != "anytls,mlkem" {
		t.Fatalf("trojan mode features %v", fs)
	}
	if _, err := CompileEnv(trm, skeleton(t), Env{RouterAddrs: testRouter, CoreChecked: true, OutCaps: map[string]bool{"anytls": true, "mlkem": true}}); err == nil {
		t.Fatal("inbound requirement skipped by an outbound probe")
	}
	if _, err := CompileEnv(trm, skeleton(t), Env{RouterAddrs: testRouter, CoreChecked: true, OutCaps: map[string]bool{"anytls": true, "mlkem": true}, InCaps: map[string]bool{"trojan": true}}); err != nil {
		t.Fatalf("both probed: %v", ErrFindings(err))
	}
}

func TestCoreGateTrojanOutboundAllowedOnBaseCore(t *testing.T) {
	// The registry keeps trojan outbound at the base core while its listener
	// needs v1.19.3: a trojan-only requirement on the outbound side is base.
	p, _ := intent.Protocol("trojan")
	if p.MinCore() != intent.BaseCore() || !intent.CoreAtLeast("v1.19.2", p.MinCore()) || intent.CoreAtLeast("v1.19.2", p.InboundMinCore()) {
		t.Fatal("trojan outbound must stay on v1.19.2, inbound needs v1.19.3")
	}
	md := inboundMode(t, "ss2022", "vless-reality")
	doc := md.Intent.Doc
	doc["self_nodes"] = []any{map[string]any{"id": "hk1", "region": "HK", "node_ref": "node_hk_old", "mode": "direct", "via": nil}} // v2.2.0: mlkem off
	doc["self_pools"] = []any{map[string]any{"id": "main", "members": []any{"hk1"}}, map[string]any{"id": "ai", "members": []any{"hk1"}}}
	if _, err := CompileEnv(md, skeleton(t), Env{RouterAddrs: testRouter, CoreChecked: true, Core: "v1.19.2"}); err != nil {
		t.Fatalf("ss2022 + vless-reality listeners on v1.19.2: %v", ErrFindings(err))
	}
}

func TestAuditWithListenersNeedsNoRouterAddrs(t *testing.T) {
	md := inboundMode(t, "ss2022")
	if _, err := CompileEnv(md, skeleton(t), auditEnv); err != nil {
		t.Fatalf("audit compile: %v", ErrFindings(err))
	}
}

// mlkemPins are the v2.2.0 listener-free pins (with the ML-KEM line).
func mlkemPins() []string {
	want := []string{"2b053745cd27b4497a1cc99c43af01dccba40bc662e741eb839cf19973ecf178", "2aad2380a60f8eacde3f24c911a21ef0ec5bd2cf236fb94305102c0aa13eba6c"}
	return want
}

// withoutMLKEM removes the v2.2.0 reality-opts key-share line.
func withoutMLKEM(s string) string {
	return strings.ReplaceAll(s, "      support-x25519mlkem768: true\n", "")
}

// withoutV21 removes the v2.1.0 download group and inner rule and restores
// the pre-v2.1.1 rule set host (the only v2.1.x changes to a listener-free
// compile).
func withoutV21(s string) string {
	s = strings.ReplaceAll(s, ruleProviderBase, "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/")
	s = strings.Replace(s, "  - \"IN-TYPE,INNER,"+gDownload+"\"\n", "", 1)
	i := strings.Index(s, "  - name: \""+gDownload+"\"\n")
	if i < 0 {
		return s
	}
	j := strings.Index(s[i+1:], "\n  - name: ")
	if j < 0 {
		j = strings.Index(s[i+1:], "\nrule-providers:")
	}
	return s[:i] + s[i+1+j+1:]
}

// v2.2.0: a vless-reality self node carries the X25519MLKEM768 key share
// unless its credential says mlkem off; with it the node needs v1.19.9.
func TestEmitRealityMLKEM(t *testing.T) {
	md := mustV4(t, fixtureDoc())
	text := string(mustCompile(t, md).text)
	if !strings.Contains(text, "    reality-opts:\n      public-key: \""+strings.Repeat("A", 43)+"\"\n      short-id: \"ab12\"\n      support-x25519mlkem768: true\n") {
		t.Fatal("reality node without the key share")
	}
	doc := fixtureDoc()
	doc["self_nodes"].([]any)[0].(map[string]any)["node_ref"] = "node_hk_old"
	old := string(mustCompile(t, mustV4(t, doc)).text)
	if strings.Contains(old, "support-x25519mlkem768") {
		t.Fatal("mlkem off still emits the key share")
	}
	one := fixtureDoc()
	one["self_nodes"] = one["self_nodes"].([]any)[:1]
	one["self_pools"] = []any{map[string]any{"id": "main", "members": []any{"hk1"}}, map[string]any{"id": "ai", "members": []any{"hk1"}}}
	om := mustV4(t, one)
	if need, code := CoreRequirement(om); need != MLKEMMinCore || code != "outbound_core_version" {
		t.Fatalf("requirement %s %s", need, code)
	}
	for core, ok := range map[string]bool{"v1.19.8": false, "v1.19.9": true} {
		if _, err := CompileEnv(om, skeleton(t), Env{CoreChecked: true, Core: core}); (err == nil) != ok {
			t.Fatalf("%s: %v", core, ErrFindings(err))
		}
	}
}
