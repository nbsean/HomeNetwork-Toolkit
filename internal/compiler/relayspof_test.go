package compiler

import (
	"path/filepath"
	"strings"
	"testing"
)

// B3 relay_spof warning. Synthetic fixtures only.

const spofPathA = "groups." + subGroupPrefix + "a"

// spofDoc: one airport, the default landing pool holds only the relay node
// us1, whose dialer (🚀 标准前置 = [✈️ S-a]) hinges on sub_a.
func spofDoc() map[string]any {
	d := fixtureDoc()
	d["airports"] = d["airports"].([]any)[:1]
	d["self_pools"].([]any)[0].(map[string]any)["members"] = []any{"us1"}
	return d
}

func spofFindings(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Code == "relay_spof" {
			out = append(out, f)
		}
	}
	return out
}

func wantSPOF(t *testing.T, fs []Finding, path string) {
	t.Helper()
	got := spofFindings(fs)
	if len(got) != 1 || got[0].Severity != sevWarn || got[0].Path != path {
		t.Fatalf("want one relay_spof warn at %s, got %v", path, fs)
	}
}

func noSPOF(t *testing.T, name string, fs []Finding) {
	t.Helper()
	if got := spofFindings(fs); len(got) != 0 {
		t.Fatalf("%s: unexpected relay_spof %v", name, got)
	}
}

// (a): the landing pool's only member is a relay pinned to sub_a. The
// Proxies upstream (✈️ S-a) is not an escape. Rule (b) also holds on the
// same front: still exactly one finding.
func TestRelaySPOFLandingPoolSingleFront(t *testing.T) {
	v := mustCompile(t, mustV4(t, spofDoc()))
	wantSPOF(t, v.Findings(), spofPathA)
	if hasFail(v.Findings()) {
		t.Fatalf("relay_spof must never be a fail: %v", v.Findings())
	}
	// Two airports, two relays both pinned to airport a: the 🌐 全局FALLBACK
	// upstream does not clear (a).
	d := fixtureDoc()
	nodes := d["self_nodes"].([]any)
	nodes[1].(map[string]any)["via"] = map[string]any{"airport": "a"}
	d["self_nodes"] = append(nodes, map[string]any{"id": "jp1", "region": "JP", "node_ref": "node_hk", "mode": "relay", "via": map[string]any{"airport": "a", "region": "JP"}})
	d["self_pools"].([]any)[0].(map[string]any)["members"] = []any{"us1", "jp1"}
	wantSPOF(t, mustCompile(t, mustV4(t, d)).Findings(), spofPathA)
}

// (b) in isolation: Proxies leads with a non-pool group (so (a) does not
// apply) and more than half of the business groups hinge on sub_a.
func TestRelaySPOFBusinessMajority(t *testing.T) {
	m, e := builtModel(t, spofDoc())
	m.pruneRegionGroups()
	groupOf(m, gProxies).proxies = []string{gSelfRelay, subGroupPrefix + "a"}
	// standard profile: Proxies, 成本优化, Netflix, YouTube, 海外流媒体 = 5 of 8.
	wantSPOF(t, checkModel(m, e, ""), spofPathA)
	// minimal profile: Proxies, 成本优化 = 2 of 5, not a majority.
	d := spofDoc()
	d["general"].(map[string]any)["rule_profile"] = "minimal"
	m, e = builtModel(t, d)
	m.pruneRegionGroups()
	groupOf(m, gProxies).proxies = []string{gSelfRelay, subGroupPrefix + "a"}
	noSPOF(t, "minimal", checkModel(m, e, ""))
}

func TestRelaySPOFNegatives(t *testing.T) {
	twoFronts := fixtureDoc()
	nodes := twoFronts["self_nodes"].([]any)
	nodes[1].(map[string]any)["via"] = map[string]any{"airport": "a"}
	twoFronts["self_nodes"] = append(nodes, map[string]any{"id": "jp1", "region": "JP", "node_ref": "node_hk", "mode": "relay", "via": map[string]any{"airport": "b"}})
	twoFronts["self_pools"].([]any)[0].(map[string]any)["members"] = []any{"us1", "jp1"}
	directEscape := spofDoc()
	directEscape["self_pools"].([]any)[0].(map[string]any)["members"] = []any{"us1", "hk1"}
	redundant := fixtureDoc() // us1 via role standard: 🚀 标准前置 reaches sub_a and sub_b
	redundant["self_pools"].([]any)[0].(map[string]any)["members"] = []any{"us1"}
	single := fixtureDoc()
	single["airports"] = single["airports"].([]any)[:1]
	for name, d := range map[string]map[string]any{
		"default fixture":        fixtureDoc(),
		"default single airport": single,
		"pinned region fixture":  pinnedRegionDoc(),
		"direct escape":          directEscape,
		"two fronts":             twoFronts,
		"redundant dialer":       redundant,
		"airports 0":             selfHostedDoc(),
	} {
		noSPOF(t, name, mustCompile(t, mustV4(t, d)).Findings())
	}
}

// Sensitive groups are never counted, named or relaxed: pinnedRegionDoc's
// 🤖 AI专用 pool holds only a pinned relay and raises nothing; with a SPOF on
// the landing pool, the sensitive groups keep their fail-closed shape.
func TestRelaySPOFLeavesSensitiveFailClosed(t *testing.T) {
	v := mustCompile(t, mustV4(t, spofDoc()))
	for _, f := range spofFindings(v.Findings()) {
		if strings.Contains(f.Path, gAI) || strings.Contains(f.Path, gHQ) {
			t.Fatalf("relay_spof names a sensitive group: %v", f)
		}
	}
	m := reread(t, string(v.text))
	for _, s := range sensitiveTable {
		g := groupOf(m, s.group)
		if g.proxies[len(g.proxies)-1] != "REJECT" || m.reach(s.group)["DIRECT"] || m.reach(s.group)[gProxies] {
			t.Fatalf("%s must stay fail-closed: %v", s.group, g.proxies)
		}
	}
}

// render_report carries the finding with can_apply=true (the LuCI warn
// acknowledgement gates apply); audit_v4 counts it in summary.warn.
func TestRelaySPOFReportAndAuditSummary(t *testing.T) {
	etc := writeFixture(t, spofDoc())
	root := t.TempDir()
	p := Paths{Etc: etc, Staging: filepath.Join(root, "staging", "v4"), ConfigDir: filepath.Join(root, "config"),
		Share: repoRoot(t), RunDir: filepath.Join(root, "run")}
	md := DetectMode(etc)
	man, err := Stage(p.Staging, mustCompile(t, md))
	if err != nil {
		t.Fatal(err)
	}
	r := Report(p, "")
	fs := r["findings"].([]Finding)
	wantSPOF(t, fs, spofPathA)
	if r["can_apply"] != true || summarize(fs)["warn"] != 1 {
		t.Fatalf("report: can_apply=%v summary=%v", r["can_apply"], summarize(fs))
	}
	if base := mustCompile(t, mustV4(t, fixtureDoc())); summarize(base.Findings())["warn"] != 0 {
		t.Fatalf("default fixture warns: %v", base.Findings())
	}
	s, err := VerifyStaged(p.Staging, man.GenerationID, md)
	if err != nil {
		t.Fatal(err)
	}
	if err := Promote(s, ConfigPath(p.ConfigDir)); err != nil || MarkApplied(p.Staging, s) != nil {
		t.Fatal(err)
	}
	a := Audit(p)
	wantSPOF(t, a["findings"].([]Finding), "live."+spofPathA)
	if a["pass"] != true || a["summary"].(map[string]any)["warn"] != 1 {
		t.Fatalf("audit: pass=%v summary=%v", a["pass"], a["summary"])
	}
}
