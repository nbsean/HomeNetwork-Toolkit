// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
)

func TestInspectHits(t *testing.T) {
	d := fixtureDoc()
	delete(d, "personal_ref")
	d["custom_rules"] = []any{map[string]any{"type": "DOMAIN", "value": "x.invalid", "target": "DIRECT"}}
	rows, _ := inspectRows(d)
	live := make([]any, len(rows)+2)
	live[2] = map[string]any{"type": "Domain", "proxy": "DIRECT", "payload": "x.invalid", "extra": map[string]any{"hitCount": 5, "missCount": 10}}
	data, _ := json.Marshal(map[string]any{"rules": live})
	f := make([]RuleFinding, 1)
	var decoded struct{ Rules []ObservedRule }
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	AttachRuleHits(d, f, decoded.Rules)
	if f[0].Hits == nil || *f[0].Hits != 5 || f[0].Misses != 10 {
		t.Fatal("missing counters")
	}
	f[0] = RuleFinding{}
	decoded.Rules[2].Proxy = "REJECT"
	AttachRuleHits(d, f, decoded.Rules)
	if f[0].Hits != nil {
		t.Fatal("stale counter")
	}
}

func BenchmarkInspectLarge(b *testing.B) {
	d := fixtureDoc()
	delete(d, "personal_ref")
	d["rule_sets"] = []any{map[string]any{"id": "list", "behavior": "domain", "format": "text"}}
	d["custom_rules"] = []any{map[string]any{"type": "RULE-SET", "value": "list", "target": "REJECT", "late": true}, map[string]any{"type": "DOMAIN-SUFFIX", "value": "example.invalid", "target": "DIRECT"}}
	var buf strings.Builder
	for i := 0; i < 150000; i++ {
		fmt.Fprintf(&buf, "+.a%d.example.invalid\n", i)
	}
	data := []byte(buf.String())
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		f, _ := InspectRules(context.Background(), d, false, func(k string) []byte {
			if k == "u-list.txt" {
				return data
			}
			return nil
		})
		if f[1].Kind != "conflict" || f[1].Matches[0].Count != 150000 {
			b.Fatal("missed overlap")
		}
	}
}

func TestInspectLowMemory(t *testing.T) {
	d := fixtureDoc()
	d["custom_rules"] = []any{map[string]any{"type": "GEOSITE", "value": "youtube", "target": "YOUTUBE"}}
	f, partial := InspectRules(context.Background(), d, true, func(k string) []byte {
		if k != "GeoSite.dat" {
			t.Fatalf("unexpected cache read: %s", k)
		}
		return pbSite("YOUTUBE", pbDomain(2, "video.invalid"))
	})
	if !partial || f[0].Kind != "partial" || len(f[0].Matches) != 1 || f[0].Matches[0].Full {
		t.Fatal(f)
	}
	f, partial = InspectRules(context.Background(), d, true, func(string) []byte { return nil })
	if !partial || f[0].Kind != "unchecked" {
		t.Fatal(f)
	}
}

func TestInspectPriority(t *testing.T) {
	d := fixtureDoc()
	delete(d, "personal_ref")
	d["service_routes"] = map[string]any{"google": "HQ_IP", "google-gemini": "AI"}
	a := map[string]any{"type": "DOMAIN-SUFFIX", "value": "api.invalid", "target": "HQ_IP"}
	d["custom_rules"] = []any{a, a, map[string]any{"type": "DOMAIN", "value": "x.invalid", "target": "DIRECT", "disabled": true},
		map[string]any{"type": "GEOSITE", "value": "youtube", "target": "YOUTUBE"},
		map[string]any{"type": "DOMAIN-SUFFIX", "value": "douyin.com", "target": "CHINA"}}
	findings, partial := InspectRules(context.Background(), d, false, func(k string) []byte {
		switch {
		case k == "GeoSite.dat":
			return pbSite("YOUTUBE", pbDomain(2, "video.invalid"))
		case strings.HasSuffix(k, "google-gemini_domain.mrs"):
			return []byte("bot.api.invalid\nchat.api.invalid")
		case strings.HasSuffix(k, "youtube_domain.mrs"):
			return []byte("+.video.invalid")
		}
		return nil
	})
	if !partial || findings[0].Kind != "conflict" || findings[1].Kind != "duplicate" || findings[2].Kind != "disabled" || findings[3].Kind != "covered" || findings[4].Kind != "conflict" {
		t.Fatalf("%+v", findings)
	}
	m := findings[0].Matches[0]
	if m.Target != "AI" || m.Earlier || m.Count != 2 || m.Full {
		t.Fatal(m)
	}
	after := maps.Clone(d)
	after["custom_rules"] = asList(d["custom_rules"])[4:]
	if RuleDNSChanged(d, after) {
		t.Fatal("domain-only edit changed DNS")
	}
}
func TestInspectCacheDNS(t *testing.T) {
	d := fixtureDoc()
	delete(d, "personal_ref")
	d["rule_sets"] = []any{map[string]any{"id": "custom", "behavior": "domain", "format": "text"}}
	d["custom_rules"] = []any{map[string]any{"type": "RULE-SET", "value": "custom", "target": "AI"},
		map[string]any{"type": "DOMAIN", "value": "chat.invalid", "target": "AI", "late": true}}
	f, _ := InspectRules(context.Background(), d, false, func(k string) []byte {
		if k == "u-custom.txt" {
			return []byte("chat.invalid\nother.invalid")
		}
		return nil
	})
	if f[0].Kind != "partial" || f[1].Kind != "covered" || !f[1].Matches[0].Earlier {
		t.Fatal(f)
	}
	after := maps.Clone(d)
	after["custom_rules"] = asList(d["custom_rules"])[1:]
	if !RuleDNSChanged(d, after) {
		t.Fatal("missing DNS change")
	}
}

func TestInspectPrefixOverlap(t *testing.T) {
	d := fixtureDoc()
	d["custom_rules"] = []any{
		map[string]any{"type": "IP-CIDR", "value": "203.0.113.0/24", "target": "PROXY"},
		map[string]any{"type": "IP-CIDR", "value": "203.0.113.3/32", "target": "REJECT", "no_resolve": true},
		map[string]any{"type": "IP-CIDR6", "value": "2001:db8::/48", "target": "AI"},
	}
	rows, _ := InspectRules(context.Background(), d, true, func(string) []byte { return nil })
	if rows[0].Kind != "conflict" || rows[1].Kind != "conflict" || rows[2].Kind != "none" || rows[1].Matches[0].Full || !rows[1].Matches[0].Earlier {
		t.Fatal(rows)
	}
}
