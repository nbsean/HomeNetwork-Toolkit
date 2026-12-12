package compiler

import (
	"strings"
	"testing"
)

// B1 region-group pruning. Synthetic fixtures only.

// pinnedRegionDoc is fixtureDoc with the relay node pinned to the HK group
// of subscription b (via.region): 🇭🇰 HK-b is its dialer-proxy.
func pinnedRegionDoc() map[string]any {
	d := fixtureDoc()
	d["self_nodes"].([]any)[1].(map[string]any)["via"] = map[string]any{"airport": "b", "region": "HK"}
	return d
}

// builtModel is the model as compiled, before pruning.
func builtModel(t *testing.T, doc map[string]any) (*model, expect) {
	t.Helper()
	md := mustV4(t, doc)
	p := newPlan(md.Intent.Doc)
	m := p.build()
	m.setRules(p.rules(md.Intent.Doc, personalList(md.Intent.Doc, md.Vault)), false)
	return m, p.expectOf()
}

func regionNames(m *model) []string {
	var out []string
	for _, g := range m.groups {
		if isRegionGroup(g.name) {
			out = append(out, g.name)
		}
	}
	return out
}

func gidxConsistent(t *testing.T, m *model) {
	t.Helper()
	if len(m.gidx) != len(m.groups) {
		t.Fatalf("gidx size %d, groups %d", len(m.gidx), len(m.groups))
	}
	for i, g := range m.groups {
		if m.gidx[g.name] != i {
			t.Fatalf("gidx[%s] = %d want %d", g.name, m.gidx[g.name], i)
		}
	}
}

func TestPruneDefaultFixtureDropsAllSixRegionGroups(t *testing.T) {
	m, e := builtModel(t, fixtureDoc())
	before := regionNames(m)
	want := "🇭🇰 HK-a,🇺🇸 US-a,🇭🇰 HK-b,🇺🇸 US-b,🇭🇰 HK-主备,🇺🇸 US-主备"
	if strings.Join(before, ",") != want {
		t.Fatalf("fixture region groups: %v", before)
	}
	n := len(m.groups)
	m.pruneRegionGroups()
	if r := regionNames(m); len(r) != 0 || len(m.groups) != n-6 {
		t.Fatalf("left %v (%d -> %d groups)", r, n, len(m.groups))
	}
	gidxConsistent(t, m)
	if fs := checkModel(m, e, ""); hasFail(fs) {
		t.Fatalf("pruned model must stay clean: %v", fs)
	}
	text := string(mustCompile(t, mustV4(t, fixtureDoc())).text)
	for _, g := range before {
		if strings.Contains(text, g) {
			t.Fatalf("compiled text still names %s", g)
		}
	}
}

// A rule pinning <R>-主备 keeps it and its members; dropping the rule
// prunes the backup first and its members on the next pass (fixpoint).
func TestPruneFixpointThroughBackupGroup(t *testing.T) {
	m, e := builtModel(t, fixtureDoc())
	m.rules = append([]string{"DOMAIN,pin.example,🇭🇰 HK-主备"}, m.rules...)
	m.pruneRegionGroups()
	if got := strings.Join(regionNames(m), ","); got != "🇭🇰 HK-a,🇭🇰 HK-b,🇭🇰 HK-主备" {
		t.Fatalf("kept %s", got)
	}
	if fs := checkModel(m, e, ""); hasFail(fs) {
		t.Fatalf("kept model must stay clean: %v", fs)
	}
	m.rules = m.rules[1:]
	m.pruneRegionGroups()
	if r := regionNames(m); len(r) != 0 {
		t.Fatalf("fixpoint left %v", r)
	}
	gidxConsistent(t, m)
}

func TestPruneKeepsSubRuleAndMemberReferences(t *testing.T) {
	m, _ := builtModel(t, fixtureDoc())
	m.subRules = map[string][]string{"hn_in_l0": {"DOMAIN,x.example,🇺🇸 US-a", "MATCH,DIRECT"}}
	groupOf(m, gProxies).proxies = append(groupOf(m, gProxies).proxies, "🇭🇰 HK-b")
	m.pruneRegionGroups()
	if got := strings.Join(regionNames(m), ","); got != "🇺🇸 US-a,🇭🇰 HK-b" {
		t.Fatalf("kept %s", got)
	}
	// A self-reference is not a reference.
	m2, _ := builtModel(t, fixtureDoc())
	groupOf(m2, "🇭🇰 HK-a").proxies = []string{"🇭🇰 HK-a"}
	m2.pruneRegionGroups()
	if r := regionNames(m2); len(r) != 0 {
		t.Fatalf("self-referenced group kept: %v", r)
	}
}

// An empty region group is pruned even when referenced, and is removed
// from the proxies lists that named it.
func TestPruneDropsEmptyRegionGroup(t *testing.T) {
	m, _ := builtModel(t, fixtureDoc())
	m.rules = append([]string{"DOMAIN,pin.example,🇭🇰 HK-主备"}, m.rules...)
	groupOf(m, "🇭🇰 HK-b").use = nil
	m.pruneRegionGroups()
	if got := strings.Join(regionNames(m), ","); got != "🇭🇰 HK-a,🇭🇰 HK-主备" {
		t.Fatalf("kept %s", got)
	}
	if got := strings.Join(groupOf(m, "🇭🇰 HK-主备").proxies, ","); got != "🇭🇰 HK-a" {
		t.Fatalf("backup members %s", got)
	}
	gidxConsistent(t, m)
}

// Non-region groups are never pruned, referenced or not.
func TestPruneLeavesNonRegionGroups(t *testing.T) {
	m, _ := builtModel(t, fw3Doc())
	m.addGroup(group{name: poolGroupPrefix + "unused", typ: "fallback"})
	n := len(m.groups)
	m.pruneRegionGroups()
	if len(m.groups) != n {
		t.Fatalf("%d -> %d groups", n, len(m.groups))
	}
}

// Kept case: a region group pinned by a relay via.region dialer survives
// and the relay still passes I-3 (dialer lands in F), in memory and after
// the I-5 re-read.
func TestPruneKeepsRelayPinnedRegionGroupI3(t *testing.T) {
	m, e := builtModel(t, pinnedRegionDoc())
	m.pruneRegionGroups()
	if got := strings.Join(regionNames(m), ","); got != "🇭🇰 HK-b" {
		t.Fatalf("kept %s", got)
	}
	if d := m.proxies[m.pidx["US-Self-Relay-us1"]].dialer; d != "🇭🇰 HK-b" || !isFrontend(d) {
		t.Fatalf("dialer %q", d)
	}
	if fs := checkModel(m, e, ""); hasFail(fs) {
		t.Fatalf("pinned model must pass I-3: %v", fs)
	}
	v := mustCompile(t, mustV4(t, pinnedRegionDoc()))
	text := string(v.text)
	if !strings.Contains(text, `dialer-proxy: "🇭🇰 HK-b"`) || !strings.Contains(text, `- name: "🇭🇰 HK-b"`) {
		t.Fatal("pinned region group or dialer missing from the text")
	}
	for _, gone := range []string{"HK-a", "US-a", "US-b", "主备"} {
		if strings.Contains(text, gone) {
			t.Fatalf("unpinned %s rendered", gone)
		}
	}
	if fs := recheck(v.text, e, m.rules); hasFail(fs) {
		t.Fatalf("I-5: %v", fs)
	}
	// Control: pointing the relay at a self group is still refused by I-3.
	m.proxies[m.pidx["US-Self-Relay-us1"]].dialer = gSelfDirect
	mustFind(t, checkModel(m, e, ""), "i3_relay_dialer")
}
