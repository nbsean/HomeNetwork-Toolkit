package compiler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FW3: OpenClash Smart (auto_smart_switch=1) rewrites url-test and
// load-balance groups to type smart before the core starts. The v4 runtime
// check tolerates exactly that rewrite when Smart is on and nothing else.
// Synthetic fixtures only.

// smartDoc is the fixture with pool "ai" on load-balance.
func smartDoc() map[string]any {
	d := fixtureDoc()
	pools := d["self_pools"].([]any)
	pools[1].(map[string]any)["strategy"] = "load-balance"
	return d
}

// fw3Doc is the device shape of FW3: one subscription, no self nodes ->
// 15 groups (1 url-test, 8 fallback, 6 select).
func fw3Doc() map[string]any {
	return map[string]any{
		"schema_version": 1,
		"airports":       []any{map[string]any{"id": "a", "role": "standard", "priority": 1, "subscription_ref": "sub_a_url"}},
		"inbound":        map[string]any{"enabled": false, "lan_allow": []any{}, "listeners": []any{}},
	}
}

func retype(t *testing.T, text, name, from, to string) string {
	t.Helper()
	old := "- name: " + q(name) + "\n    type: " + from + "\n"
	if !strings.Contains(text, old) {
		t.Fatalf("group %q of type %s not rendered", name, from)
	}
	return strings.Replace(text, old, "- name: "+q(name)+"\n    type: "+to+"\n", 1)
}

// verifyPair writes the rendered and runtime texts and runs VerifyRuntime.
func verifyPair(t *testing.T, md Mode, ren, run string, smartOK bool) []Finding {
	t.Helper()
	dir := t.TempDir()
	rp, up := filepath.Join(dir, "rendered.yaml"), filepath.Join(dir, "runtime.yaml")
	if os.WriteFile(rp, []byte(ren), 0o600) != nil || os.WriteFile(up, []byte(run), 0o600) != nil {
		t.Fatal("write")
	}
	return VerifyRuntime(rp, up, md, smartOK)
}

func wantGroupDrift(t *testing.T, fs []Finding, drift bool, what string) {
	t.Helper()
	got := strings.Contains(FailCodes(fs), "runtime_drift@proxy-groups")
	if got != drift {
		t.Fatalf("%s: drift=%v want %v (%s)", what, got, drift, FailCodes(fs))
	}
	if !drift && FailCodes(fs) != "" {
		t.Fatalf("%s: want clean, got %s", what, FailCodes(fs))
	}
}

func TestVerifyRuntimeSmartRewriteMatrix(t *testing.T) {
	md := mustV4(t, smartDoc())
	text := string(mustCompile(t, md).text)
	wantGroupDrift(t, verifyPair(t, md, text, text, false), false, "identical, smart off")
	wantGroupDrift(t, verifyPair(t, md, text, text, true), false, "identical, smart on")
	cases := []struct {
		name, group, from, to string
		smartOK, drift        bool
	}{
		{"url-test->smart on", "✈️ S-a", "url-test", "smart", true, false},
		{"load-balance->smart on", "🛡️ 自建-ai", "load-balance", "smart", true, false},
		{"url-test->smart off", "✈️ S-a", "url-test", "smart", false, true},
		{"load-balance->smart off", "🛡️ 自建-ai", "load-balance", "smart", false, true},
		{"fallback->smart on", gStd, "fallback", "smart", true, true},
		{"fallback->smart on (global)", gGlobal, "fallback", "smart", true, true},
		{"fallback->smart on (sensitive)", gAI, "fallback", "smart", true, true},
		{"select->smart on", gNetflix, "select", "smart", true, true},
		{"self direct fallback->smart on", gSelfDirect, "fallback", "smart", true, true},
		{"self relay fallback->smart on", gSelfRelay, "fallback", "smart", true, true},
		{"url-test->load-balance on", "✈️ S-a", "url-test", "load-balance", true, true},
		{"url-test->fallback on", "✈️ S-a", "url-test", "fallback", true, true},
		{"fallback->url-test off", gStd, "fallback", "url-test", false, true},
	}
	for _, c := range cases {
		run := retype(t, text, c.group, c.from, c.to)
		wantGroupDrift(t, verifyPair(t, md, text, run, c.smartOK), c.drift, c.name)
	}
	// B1 prunes unpinned region groups; a region group kept by a relay
	// via.region dialer is still tolerated as a smart rewrite.
	pmd := mustV4(t, pinnedRegionDoc())
	ptext := string(mustCompile(t, pmd).text)
	run := retype(t, ptext, "🇭🇰 HK-b", "url-test", "smart")
	wantGroupDrift(t, verifyPair(t, pmd, ptext, run, true), false, "region url-test->smart on")
	wantGroupDrift(t, verifyPair(t, pmd, ptext, run, false), true, "region url-test->smart off")
	// reverse: rendered smart is never produced; runtime url-test against a
	// rendered smart group is a drift either way.
	ren := retype(t, text, "✈️ S-a", "url-test", "smart")
	wantGroupDrift(t, verifyPair(t, md, ren, text, true), true, "smart->url-test reverse")
}

func TestVerifyRuntimeSmartOnStillRejectsOtherGroupDrift(t *testing.T) {
	md := mustV4(t, smartDoc())
	text := string(mustCompile(t, md).text)
	smart := retype(t, text, "✈️ S-a", "url-test", "smart")
	smart = retype(t, smart, "🛡️ 自建-ai", "load-balance", "smart")
	wantGroupDrift(t, verifyPair(t, md, text, smart, true), false, "both rewrites")
	mut := map[string]func(string) string{
		"name": func(s string) string {
			return strings.Replace(s, `- name: "✈️ S-a"`+"\n    type: smart", `- name: "✈️ S-x"`+"\n    type: smart", 1)
		},
		"use": func(s string) string {
			return strings.Replace(s, "    type: smart\n    use:\n      - \"sub_a\"\n", "    type: smart\n    use:\n      - \"sub_b\"\n", 1)
		},
		"use added": func(s string) string {
			return strings.Replace(s, "    type: smart\n    use:\n      - \"sub_a\"\n", "    type: smart\n    use:\n      - \"sub_a\"\n      - \"sub_b\"\n", 1)
		},
		"member added": func(s string) string {
			return strings.Replace(s, "    type: smart\n    use:\n      - \"sub_a\"\n", "    type: smart\n    use:\n      - \"sub_a\"\n    proxies:\n      - \"DIRECT\"\n", 1)
		},
		"pool member order": func(s string) string {
			old := `- name: "🛡️ 自建-main"` + "\n    type: fallback\n    proxies:\n      - \"HK-Self-Direct-hk1\"\n      - \"US-Self-Relay-us1\"\n"
			return strings.Replace(s, old, `- name: "🛡️ 自建-main"`+"\n    type: fallback\n    proxies:\n      - \"US-Self-Relay-us1\"\n      - \"HK-Self-Direct-hk1\"\n", 1)
		},
		"smart pool member": func(s string) string {
			return strings.Replace(s, "    type: smart\n    proxies:\n      - \"US-Self-Relay-us1\"\n", "    type: smart\n    proxies:\n      - \"US-Self-Relay-us1\"\n      - \"DIRECT\"\n", 1)
		},
		"group order": func(s string) string {
			a := "  - name: \"🛡️ 自建直连\"\n"
			b := "  - name: \"🛡️ 自建中转\"\n"
			i, j := strings.Index(s, a), strings.Index(s, b)
			k := j + strings.Index(s[j:], "  - name: \"🤖")
			return s[:i] + s[j:k] + s[i:j] + s[k:]
		},
		"group dropped": func(s string) string {
			i := strings.Index(s, "  - name: \"NO-MATCH\"\n")
			j := i + strings.Index(s[i:], "\nrules:") + 1
			return s[:i] + s[j:]
		},
	}
	for name, f := range mut {
		bad := f(smart)
		if bad == smart {
			t.Fatalf("%s: mutation did not apply", name)
		}
		fs := verifyPair(t, md, text, bad, true)
		if !strings.Contains(FailCodes(fs), "runtime_drift@proxy-groups") {
			t.Fatalf("%s: want runtime_drift@proxy-groups, got %q", name, FailCodes(fs))
		}
	}
}

// The two self node groups are excluded by name even if a future rendering
// made them url-test (today they are always fallback, build.go selfGroups).
func TestSmartRewriteExcludesSelfNodeGroups(t *testing.T) {
	for _, name := range []string{gSelfDirect, gSelfRelay} {
		ren, run := newModel(), newModel()
		ren.addGroup(group{name: name, typ: "url-test", proxies: []string{"REJECT"}})
		run.addGroup(group{name: name, typ: "smart", proxies: []string{"REJECT"}})
		if groupSig(ren, nil) == groupSig(run, smartBase(ren, true)) {
			t.Fatalf("%s: smart rewrite must not be tolerated", name)
		}
	}
	ren, run := newModel(), newModel()
	ren.addGroup(group{name: "✈️ S-a", typ: "url-test", use: []string{"sub_a"}})
	run.addGroup(group{name: "✈️ S-a", typ: "smart", use: []string{"sub_a"}})
	if groupSig(ren, nil) != groupSig(run, smartBase(ren, true)) || groupSig(ren, nil) == groupSig(run, smartBase(ren, false)) {
		t.Fatal("control: url-test->smart tolerated only with smartOK")
	}
}

// FW3 device regression: 15 groups, only the single url-test group is
// rewritten to smart (no extra Smart keys since smart_collect=0; a provider
// path rewrite and a non-signature key are added like OpenClash does).
func TestVerifyRuntimeFW3SingleURLTestSmartPasses(t *testing.T) {
	md := mustV4(t, fw3Doc())
	text := string(mustCompile(t, md).text)
	types := map[string]int{}
	for _, g := range newPlan(md.Intent.Doc).build().groups {
		types[g.typ]++
	}
	if len(types) != 3 || types["url-test"] != 1 || types["fallback"] != 9 || types["select"] != 6 { // v2.1.0: + the download group
		t.Fatalf("fixture shape: %v", types)
	}
	run := retype(t, text, "✈️ S-a", "url-test", "smart")
	run = strings.Replace(run, "    tolerance: 50\n", "    tolerance: 50\n    uselightgbm: false\n", 1)
	wantGroupDrift(t, verifyPair(t, md, text, run, true), false, "FW3 smart on")
	wantGroupDrift(t, verifyPair(t, md, text, run, false), true, "FW3 smart off")
}
