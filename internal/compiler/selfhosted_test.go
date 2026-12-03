package compiler

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// B2 pure self-hosted mode (airports: 0). Synthetic fixtures only.

// selfHostedDoc is fixtureDoc without airports: two direct base-core nodes
// (vless-reality + hysteria2, so the G2 fixture passes -t on both cores).
func selfHostedDoc() map[string]any {
	d := fixtureDoc()
	delete(d, "airports")
	baseOnly(d)
	return d
}

func TestSelfHostedCompilesWithoutSubscriptionGroups(t *testing.T) {
	md := mustV4(t, selfHostedDoc())
	v := mustCompile(t, md)
	text := string(v.text)
	if !strings.Contains(text, "\nproxy-providers: {}\n") || strings.Contains(text, "sub_") {
		t.Fatal("pure self-hosted must emit an empty proxy-providers map")
	}
	root, err := policy.ParseBoundedYAML(v.text, policy.MaxRuntimePolicyBytes, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := modelFromYAML(root)
	if !ok || len(m.providers) != 0 {
		t.Fatalf("re-read: ok=%v providers=%d", ok, len(m.providers))
	}
	for _, g := range m.groups {
		if isFrontend(g.name) || len(g.use) > 0 {
			t.Fatalf("frontend / provider group %q in pure self-hosted output", g.name)
		}
		// G2 structure: every non-select group has members.
		if g.typ != "select" && len(g.proxies) == 0 {
			t.Fatalf("group %q has no members", g.name)
		}
	}
	if got := strings.Join(groupOf(m, gProxies).proxies, ","); got != poolGroupPrefix+"main" {
		t.Fatalf("Proxies = %s", got)
	}
	if got := strings.Join(groupOf(m, gCost).proxies, ","); got != gProxies {
		t.Fatalf("成本优化 = %s", got)
	}
	// Every invariant on the re-read text, and no warn/fail finding at all.
	if fs := checkModel(m, newPlan(md.Intent.Doc).expectOf(), ""); len(fs) != 0 {
		t.Fatalf("findings: %v", fs)
	}
	if fs := v.Findings(); hasFail(fs) {
		t.Fatalf("compile findings: %v", fs)
	}
	// Proxies never reaches DIRECT (the fail-closed property a terminal
	// REJECT would add; no invariant requires a terminal on Proxies).
	if m.reach(gProxies)["DIRECT"] {
		t.Fatal("Proxies reaches DIRECT")
	}
	// Deterministic.
	if v2 := mustCompile(t, md); string(v2.text) != text {
		t.Fatal("compile not deterministic")
	}
}

func TestSelfHostedAuditAndRuntimeVerify(t *testing.T) {
	etc := writeFixture(t, selfHostedDoc())
	root := t.TempDir()
	p := Paths{Etc: etc, Staging: filepath.Join(root, "staging", "v4"), ConfigDir: filepath.Join(root, "config"),
		Share: repoRoot(t), RunDir: filepath.Join(root, "run")}
	md := DetectMode(etc)
	man, err := Stage(p.Staging, mustCompile(t, md))
	if err != nil {
		t.Fatal(err)
	}
	if r := Report(p, ""); r["can_apply"] != true {
		t.Fatalf("report: %v", r)
	}
	s, err := VerifyStaged(p.Staging, man.GenerationID, md)
	if err != nil {
		t.Fatal(err)
	}
	target := ConfigPath(p.ConfigDir)
	if err := Promote(s, target); err != nil || MarkApplied(p.Staging, s) != nil {
		t.Fatal(err)
	}
	if a := Audit(p); a["pass"] != true {
		t.Fatalf("audit: %v", a)
	}
	if fs := VerifyRuntime(target, target, md, false); len(fs) != 0 {
		t.Fatalf("runtime verify: %v", fs)
	}
}

// A relay node in a hand-built 0-airport model (bypassing intent) has no
// frontend to land in: I-3 refuses it.
func TestSelfHostedRelayFailsI3(t *testing.T) {
	m, exp := builtModel(t, selfHostedDoc())
	m.addProxy(proxyNode{name: "US-Self-Relay-x", dialer: gStd})
	if !codesOf(checkModel(m, exp, ""))["ref_unknown"] {
		t.Fatal("dangling relay dialer must fail")
	}
}
