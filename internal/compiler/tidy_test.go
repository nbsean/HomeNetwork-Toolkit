// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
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

// v2.1.0 tidy: public URL inline + vault ref dropped, redundant community
// sets removed, reject sets made late, single-line rules removed only when
// a later rule provably routes all of their space to the same target.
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
		rule("DOMAIN", "localhost", "DIRECT"),              // 0 covered by private_domain (C3)
		rule("PROCESS-NAME", "agent-x", "DIRECT"),          // 1 never proven
		rule("DOMAIN-SUFFIX", "douyin.com", "CHINA"),       // 2 kept: built-in C6 sends it DIRECT first
		rule("DOMAIN-SUFFIX", "deepseek.com", "DIRECT"),    // 3 covered by C6 DIRECT
		rule("DOMAIN-SUFFIX", "gstatic.com", "HQ_IP"),      // 4 covered by GEOSITE,google -> HQ (rule 9)
		rule("DOMAIN-SUFFIX", "googleapis.cn", "HQ_IP"),    // 5 not in google -> kept (google_domain is Proxies? not covering)
		rule("RULE-SET", "reject_non_ip", "REJECT"),        // 6 -> late
		rule("RULE-SET", "lan_non_ip", "DIRECT"),           // 7 dropped with its set
		rule("RULE-SET", "apple_cdn", "DIRECT_FIRST"),      // 8 dropped with its set
		rule("GEOSITE", "google", "HQ_IP"),                 // 9 kept (GEOSITE rules are never dropped)
		rule("DOMAIN-SUFFIX", "bytedance.com", "DIRECT"),   // 10 target differs from cn_domain? covered by C6 DIRECT bytedance.com -> drop
		rule("DOMAIN-SUFFIX", "example-x.invalid", "AI"),   // 11 unique -> kept silently
		rule("RULE-SET", "ai_non_ip", "AI"),                // 12
		rule("RULE-SET", "private_one", "PROXY"),           // 13 private url stays in vault
		rule("DOMAIN-SUFFIX", "steampowered.com", "PROXY"), // 14 kept: resolving IP rules (fixture) may capture it first
	}
	st := fixtureStore(t)
	for _, r := range []string{"rs_reject_non_ip", "rs_lan_non_ip", "rs_apple_cdn", "rs_ai_non_ip"} {
		if err := st.Put(r, vault.Cred{Type: vault.TypeURL, Value: "https://rules.example.invalid/List/" + strings.TrimPrefix(r, "rs_") + ".conf"}, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	st.Put("rs_private_one", vault.Cred{Type: vault.TypeURL, Value: "https://rules.example.invalid/sub/x?token=abc"}, "2026-01-01T00:00:00Z")
	pl := Tidy(TidyInput{Doc: d, Vault: st, GeoSite: tidyGeo(), Sets: map[string][]byte{"u-ai_non_ip": []byte("DOMAIN-SUFFIX,openai.com\n"), "u-private_one": []byte("+.internal.example\n")}})
	if strings.Join(pl.Inline, ",") != "reject_non_ip,ai_non_ip" || strings.Join(pl.DropSets, ",") != "lan_non_ip,apple_cdn" || strings.Join(pl.Late, ",") != "reject_non_ip" {
		t.Fatalf("sets: inline=%v drop=%v late=%v", pl.Inline, pl.DropSets, pl.Late)
	}
	if len(pl.DeleteRefs) != 4 {
		t.Fatalf("delete refs %v", pl.DeleteRefs)
	}
	var dropped []string
	for _, r := range pl.DropRules {
		dropped = append(dropped, r.Value)
	}
	if got := strings.Join(dropped, ","); got != "localhost,deepseek.com,gstatic.com,bytedance.com" {
		t.Fatalf("dropped rules: %s (%v)", got, pl.DropRules)
	}
	keptWhy := map[string]string{}
	for _, r := range pl.Kept {
		keptWhy[r.Value] = r.Reason
	}
	if keptWhy["steampowered.com"] == "" || !strings.HasPrefix(keptWhy["douyin.com"], "target_differs:builtin:DOMAIN-SUFFIX,douyin.com") {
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
	if again := Tidy(TidyInput{Doc: pl.Doc, Vault: st, GeoSite: tidyGeo()}); again.Changed {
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
