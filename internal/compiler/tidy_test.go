// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// pb helpers: hand-encoded GeoSiteList (field 1 GeoSite{1 code, 2 Domain{1
// type, 2 value, 3 Attribute{1 key}}}).
func pbLen(num int, b []byte) []byte {
	out := []byte{byte(num<<3 | 2)}
	n := len(b)
	for n >= 0x80 {
		out = append(out, byte(n)|0x80)
		n >>= 7
	}
	return append(append(out, byte(n)), b...)
}

func pbDomain(typ int, v string, attrs ...string) []byte {
	b := append([]byte{1 << 3, byte(typ)}, pbLen(2, []byte(v))...)
	for _, a := range attrs {
		b = append(b, pbLen(3, pbLen(1, []byte(a)))...)
	}
	return b
}

func pbSite(code string, doms ...[]byte) []byte {
	b := pbLen(1, []byte(code))
	for _, d := range doms {
		b = append(b, pbLen(2, d)...)
	}
	return pbLen(1, b)
}

func tidyGeo() []byte {
	var b []byte
	b = append(b, pbSite("CN", pbDomain(2, "douyin.com"), pbDomain(2, "bytedance.com"), pbDomain(2, "steampowered.com", "cn"))...)
	b = append(b, pbSite("GOOGLE", pbDomain(2, "google.com"), pbDomain(2, "gstatic.com"), pbDomain(2, "ggpht.com"), pbDomain(3, "www.google.cn"))...)
	b = append(b, pbSite("PRIVATE", pbDomain(2, "local"), pbDomain(3, "localhost"))...)
	b = append(b, pbSite("PAYPAL", pbDomain(2, "paypal.com"), pbDomain(2, "paypal.cn", "cn"))...)
	b = append(b, pbSite("STEAM", pbDomain(2, "steampowered.com", "cn"), pbDomain(2, "steamcommunity.com"))...)
	return b
}

func TestGeositeDecode(t *testing.T) {
	g := geositeCategories(tidyGeo(), []string{"cn", "google", "paypal@cn", "nope"})
	if len(g["cn"]) != 3 || len(g["google"]) != 4 || len(g["paypal@cn"]) != 1 || g["paypal@cn"][0].v != "paypal.cn" {
		t.Fatalf("decoded: %v", g)
	}
	if _, ok := g["nope"]; ok {
		t.Fatal("absent category reported")
	}
	if g := geositeCategories([]byte{0xff, 0xff}, []string{"cn"}); len(g) != 0 {
		t.Fatal("garbage decoded")
	}
}

func tidyForTest(t *testing.T, d map[string]any, st *vault.Store, low bool, read CacheReader) TidyPlan {
	t.Helper()
	res := intent.Validate(d, st)
	if len(res.Errors) != 0 {
		t.Fatal(res.Errors)
	}
	before, err := json.Marshal(res.Doc)
	if err != nil {
		t.Fatal(err)
	}
	pl := Tidy(t.Context(), intent.Loaded{Doc: res.Doc, Uses: res.Uses}, st, low, read)
	if after, err := json.Marshal(res.Doc); err != nil || string(before) != string(after) {
		t.Fatal("tidy preview mutated the input")
	}
	return pl
}

// Previously names alone caused these three personal sets to disappear
// or change priority. Neither a filename nor GeoSite proves MRS coverage.
func TestTidyPlan(t *testing.T) {
	d := fixtureDoc()
	d["general"].(map[string]any)["find_process_mode"] = "strict"
	d["rule_sets"] = []any{
		map[string]any{"id": "reject_non_ip", "behavior": "classical", "format": "text", "url_ref": "rs_reject_non_ip"},
		map[string]any{"id": "lan_non_ip", "behavior": "classical", "format": "text", "url_ref": "rs_lan_non_ip"},
		map[string]any{"id": "apple_cdn", "behavior": "domain", "format": "text", "url_ref": "rs_apple_cdn"},
		map[string]any{"id": "ai_non_ip", "behavior": "classical", "format": "text", "url_ref": "rs_ai_non_ip"},
		map[string]any{"id": "private_one", "behavior": "domain", "format": "text", "url_ref": "rs_private_one"},
	}
	rule := func(typ, v, target string) map[string]any {
		return map[string]any{"type": typ, "value": v, "target": target}
	}
	d["custom_rules"] = []any{
		rule("DOMAIN", "localhost", "DIRECT"),
		rule("PROCESS-NAME", "agent-x", "DIRECT"),
		rule("DOMAIN-SUFFIX", "douyin.com", "CHINA"),
		rule("DOMAIN-SUFFIX", "deepseek.com", "DIRECT"),
		rule("DOMAIN-SUFFIX", "gstatic.com", "HQ_IP"),
		rule("DOMAIN-SUFFIX", "googleapis.cn", "HQ_IP"),
		rule("RULE-SET", "reject_non_ip", "REJECT"),
		rule("RULE-SET", "lan_non_ip", "DIRECT"),
		rule("RULE-SET", "apple_cdn", "DIRECT_FIRST"),
		rule("GEOSITE", "google", "HQ_IP"),
		rule("DOMAIN-SUFFIX", "bytedance.com", "DIRECT"),
		rule("DOMAIN-SUFFIX", "example-x.invalid", "AI"),
		rule("RULE-SET", "ai_non_ip", "AI"),
		rule("RULE-SET", "private_one", "PROXY"),
		rule("DOMAIN-SUFFIX", "steampowered.com", "PROXY"),
		rule("DOMAIN-SUFFIX", "example-x.invalid", "AI"),
		rule("DOMAIN", "x.example-x.invalid", "AI"),
	}
	st := fixtureStore(t)
	for _, r := range []string{"rs_reject_non_ip", "rs_lan_non_ip", "rs_apple_cdn", "rs_ai_non_ip"} {
		if err := st.Put(r, vault.Cred{Type: vault.TypeURL, Value: "https://rules.example.invalid/List/" + strings.TrimPrefix(r, "rs_") + ".conf"}, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	st.Put("rs_private_one", vault.Cred{Type: vault.TypeURL, Value: "https://rules.example.invalid/sub/x?token=abc"}, "2026-01-01T00:00:00Z")
	pl := tidyForTest(t, d, st, false, func(k string) []byte {
		t.Fatal("unrelated evidence loaded", k)
		return nil
	})
	if strings.Join(pl.Inline, ",") != "reject_non_ip,lan_non_ip,apple_cdn,ai_non_ip" || len(pl.DropSets)+len(pl.Late) != 0 {
		t.Fatalf("sets: inline=%v drop=%v late=%v", pl.Inline, pl.DropSets, pl.Late)
	}
	if len(pl.DeleteRefs) != 4 {
		t.Fatalf("delete refs %v", pl.DeleteRefs)
	}
	var dropped []string
	for _, r := range pl.DropRules {
		dropped = append(dropped, r.Value)
	}
	if got := strings.Join(dropped, ","); got != "example-x.invalid,x.example-x.invalid" {
		t.Fatalf("dropped rules: %s (%v)", got, pl.DropRules)
	}
	keptWhy := map[string]string{}
	for _, r := range pl.Kept {
		keptWhy[r.Value] = r.Reason
	}
	if keptWhy["lan_non_ip"] != "source_unverified" || keptWhy["gstatic.com"] != "unverified" || keptWhy["douyin.com"] != "conflict" {
		t.Fatalf("kept reasons: %v", keptWhy)
	}
	for _, s := range asList(pl.Doc["rule_sets"]) {
		m := asMap(s)
		if m["id"] == "private_one" && (m["url_ref"] != "rs_private_one" || m["url"] != nil) {
			t.Fatal("private set left the vault")
		}
		if m["id"] == "ai_non_ip" && m["url"] == nil {
			t.Fatal("public set not inlined")
		}
	}
	if !pl.Changed {
		t.Fatal("changed false")
	}
	// the tidied document compiles; nothing else changed in it
	if v := mustCompile(t, ruleSetModeDoc(t, pl.Doc, st)); !strings.Contains(string(v.text), "RULE-SET,u-reject_non_ip,REJECT") {
		t.Fatal("reject set missing after tidy")
	}
	if again := tidyForTest(t, pl.Doc, st, true, func(string) []byte { return nil }); again.Changed {
		t.Fatalf("tidy not idempotent: %+v", again)
	}
}

func ruleSetModeDoc(t *testing.T, d map[string]any, st *vault.Store) Mode {
	t.Helper()
	dir := t.TempDir()
	if err := vault.Save(dir, st); err != nil {
		t.Fatal(err)
	}
	res := intent.Validate(d, st)
	if len(res.Errors) > 0 {
		t.Fatalf("doc invalid: %v", res.Errors)
	}
	if err := intent.Save(dir, res.Doc, 1); err != nil {
		t.Fatal(err)
	}
	return DetectMode(dir)
}

func TestTidyRequiresEarlierSharedProvider(t *testing.T) {
	for _, tc := range []string{"same", "inactive", "force", "disabled", "format", "interval", "multi", "off_ref", "low", "missing", "partial", "other"} {
		t.Run(tc, func(t *testing.T) {
			doc := businessDoc()
			delete(doc, "personal_ref")
			set := map[string]any{"id": "apple_cdn", "behavior": "domain", "format": "text", "url": sukkaBase + "domainset/apple_cdn.txt", "interval_s": 43200}
			rule := map[string]any{"type": "RULE-SET", "value": "apple_cdn", "target": "DIRECT_FIRST"}
			doc["rule_sets"], doc["custom_rules"] = []any{set}, []any{rule}
			switch tc {
			case "inactive":
				asMap(doc["general"])["disabled_rules"] = map[string]any{"@apple_cdn": true}
			case "force":
				rule["priority"] = "force"
			case "disabled":
				rule["disabled"] = true
			case "format":
				set["format"] = "yaml"
			case "interval":
				set["interval_s"] = 86400
			case "multi", "off_ref":
				doc["custom_rules"] = []any{map[string]any{"type": "RULE-SET", "value": "apple_cdn", "target": "PROXY", "disabled": tc == "off_ref"}, rule}
			case "other":
				set["url"] = "https://rules.example.invalid/apple_cdn.txt"
			}
			read := func(name string) []byte {
				if name != "sk_apple.txt" || tc == "missing" {
					return nil
				}
				if tc == "partial" {
					return []byte("+.example.org\n*.bad\n")
				}
				return []byte("+.example.org\n")
			}
			low := tc == "low"
			pl := tidyForTest(t, doc, fixtureStore(t), low, read)
			rows, _ := InspectLocalRules(t.Context(), doc, low, read, nil)
			SuggestTidy(doc, rows, SourceMatches(doc), low)
			for i, row := range rows {
				if row.Suggest != (tc == "same" && i == 0) {
					t.Fatal("Web default diverged", row)
				}
			}
			if tc == "same" {
				if len(pl.DropSets) != 1 || len(pl.DropRules) != 1 || len(asList(pl.Doc["rule_sets"])) != 0 || RuleDNSChanged(doc, pl.Doc) {
					t.Fatal("equal source not safely folded", pl.DropRules, pl.Kept)
				}
			} else if pl.Changed || len(pl.Kept) == 0 {
				t.Fatal("unproven removal", pl.DropRules, pl.Kept)
			}
		})
	}
}

func TestInspectAndTidyEffectiveDNS(t *testing.T) {
	for _, typ := range []string{"DOMAIN", "DOMAIN-SUFFIX"} {
		for _, via := range []string{"PROXY", "DIRECT"} {
			d := fixtureDoc()
			asMap(d["general"])["layered_rules"] = true
			a := map[string]any{"type": "DOMAIN-SUFFIX", "value": "personal.invalid", "target": "PROXY"}
			b := map[string]any{"type": typ, "value": "personal.invalid", "target": "PROXY", "dns_target": via}
			if typ == "DOMAIN" {
				b["value"] = "a.personal.invalid"
			}
			d["custom_rules"] = []any{a, b}
			read := func(string) []byte { return nil }
			f, _ := InspectRules(t.Context(), d, true, read)
			p := tidyForTest(t, d, fixtureStore(t), false, read)
			if via == "PROXY" {
				SuggestTidy(d, f, nil, true)
				if f[1].Kind == "conflict" || len(p.DropRules) != 0 || f[1].Suggest {
					t.Fatal("equal DNS", f, p.DropRules)
				}
				low := tidyForTest(t, d, fixtureStore(t), true, read)
				if low.Changed {
					t.Fatal("manual DNS must remain explicit", low.DropRules)
				}
				delete(b, "dns_target")
				for _, small := range []bool{false, true} {
					plain := tidyForTest(t, d, fixtureStore(t), small, read)
					rows, _ := InspectRules(t.Context(), d, small, read)
					SuggestTidy(d, rows, nil, small)
					want := !small || typ == "DOMAIN-SUFFIX"
					if rows[0].Suggest || rows[1].Suggest != want || plain.Changed != want ||
						want && (len(plain.DropRules) != 1 || plain.DropRules[0].Index+1 != rows[1].Index) {
						t.Fatal("inconsistent rule choice or index", rows, plain.DropRules)
					}
				}
			} else {
				if p.Changed || len(p.Kept) != 2 || p.Kept[1].Reason != "dns_differs" {
					t.Fatal("DNS exception removed", p.DropRules, p.Kept)
				}
				for i, r := range f {
					if r.Kind != "conflict" || len(r.Matches) != 1 || !r.Matches[0].DNS || r.Matches[0].Earlier != (i == 1) {
						t.Fatal("conflict not shown to both rules in effective order", f)
					}
				}
			}
		}
	}
}
