// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"context"
	"strings"
	"testing"
)

func TestQueryDomainListProjection(t *testing.T) {
	for _, tc := range []struct {
		data, query    string
		match, partial bool
	}{
		{"# empty\n", "host.invalid", false, true},
		{"# comment\r\n +.ExAMple.org  \r\n", "x.example.org", true, false},
		{"example.org\n", "x.example.org", false, false},
		{"+.exAmple.org", "example.org", true, false},
		{"+.example.org", "notexample.org", false, false},
		{"\tHost.invalid\n", "host.invalid", true, false},
		{"host.invalid\n*.invalid\n", "host.invalid", true, true},
		{"host.invalid\n" + strings.Repeat("x", 256), "host.invalid", true, true},
		{"host.invalid\n+.\n", "host.invalid", true, true},
		{"host.invalid\n bad,entry\n", "other.invalid", false, true},
		{"+." + strings.Repeat("x", 253), strings.Repeat("x", 253), true, false},
	} {
		domains, partial := inspectDomainLines([]byte(tc.data), strings.Count(tc.data, "\n")+1)
		match, partialLookup := reviewDomainLines([]byte(tc.data), tc.query)
		if match != tc.match || partialLookup != tc.partial || partialLookup != (partial || len(domains) == 0) {
			t.Fatalf("%q: hit=%v limited=%v", tc.query, match, partialLookup)
		}
	}
}

func TestQueryDomainPreviewAndActive(t *testing.T) {
	doc := fixtureDoc()
	delete(doc, "personal_ref")
	doc["rule_sets"] = []any{map[string]any{"id": "list", "behavior": "domain", "format": "text"}}
	doc["custom_rules"] = []any{map[string]any{"type": "RULE-SET", "value": "list", "target": "REJECT"}, map[string]any{"type": "DOMAIN", "value": "demo.invalid", "target": "DIRECT"}}
	observed := []ObservedRule{{Type: "RuleSet", Payload: "u-list", Proxy: "REJECT"}, {Type: "Domain", Payload: "demo.invalid", Proxy: "DIRECT"}}
	for _, tc := range []struct {
		data, target string
		limited      bool
	}{
		{"other.invalid", "DIRECT", false},
		{"demo.invalid", "REJECT", false},
		{"demo.invalid\n*.other", "REJECT", true},
		{"", "DIRECT", true},
	} {
		reads := 0
		get := func(file string) []byte {
			reads++
			if file != "u-list.txt" {
				t.Fatal(file)
			}
			return []byte(tc.data)
		}
		draft, active := CompareRoutes(context.Background(), doc, "demo.invalid", false, get, nil, observed, ReviewIndex{})
		if reads != 1 || draft.Target != tc.target || draft.Partial != tc.limited || active == nil || active.Target != tc.target || active.Partial != tc.limited {
			t.Fatal(reads, draft, active)
		}
	}
}

func TestExactAndSuffixOverlapKinds(t *testing.T) {
	doc := fixtureDoc()
	delete(doc, "personal_ref")
	doc["rule_sets"] = []any{map[string]any{"id": "list", "behavior": "domain", "format": "text"}}
	doc["custom_rules"] = []any{map[string]any{"type": "RULE-SET", "value": "list", "target": "REJECT"}, map[string]any{"type": "DOMAIN-SUFFIX", "value": "demo.invalid", "target": "DIRECT"}}
	f, _ := InspectRules(context.Background(), doc, false, func(k string) []byte {
		if k == "u-list.txt" {
			return []byte("host.demo.invalid\n+.host.demo.invalid\nhost.demo.invalid\nother.invalid\n")
		}
		return nil
	})
	if f[1].Kind != "conflict" || len(f[1].Matches) != 1 || f[1].Matches[0].Full || f[1].Matches[0].Count != 2 || f[0].Matches[0].Count != 3 {
		t.Fatal(f)
	}
	idx, limited := domainIndex([]domainMatcher{{'f', "exact.invalid"}, {'s', "suffix.invalid"}, {'k', "keyword"}, {'f', "*.invalid"}})
	if !limited || domainCovered(domainMatcher{'s', "exact.invalid"}, idx) || domainCovered(domainMatcher{'f', "sub.exact.invalid"}, idx) || !domainCovered(domainMatcher{'f', "sub.suffix.invalid"}, idx) || domainCovered(domainMatcher{'k', "suffix.invalid"}, idx) {
		t.Fatal(idx)
	}
}
