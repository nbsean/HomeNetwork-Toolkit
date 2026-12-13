// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"bytes"
	"context"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestReviewOrdering(t *testing.T) {
	d := fixtureDoc()
	delete(d, "personal_ref")
	d["custom_rules"] = []any{map[string]any{"type": "DOMAIN-SUFFIX", "value": "example.org", "target": "AI"}, map[string]any{"type": "DOMAIN", "value": "sub.example.org", "target": "REJECT"}}
	read := func(string) []byte { return nil }
	q := ReviewRoute(context.Background(), d, "sub.example.org", false, read)
	if q.Index != 1 || q.Target != "AI" || q.Partial {
		t.Fatal(q)
	}
	d["custom_rules"] = []any{map[string]any{"type": "IP-CIDR", "value": "192.168.10.0/24", "target": "REJECT"}}
	q = ReviewRoute(context.Background(), d, "192.168.10.1", false, read)
	if q.Index != 1 || q.Target != "REJECT" {
		t.Fatal(q)
	}
	d["custom_rules"] = []any{}
	q = ReviewRoute(context.Background(), d, "sub.example.org", false, read)
	if !q.Partial {
		t.Fatal("empty provider caches must not look certain")
	}
}

func TestObservedIndependentOfDraft(t *testing.T) {
	d := fixtureDoc()
	delete(d, "personal_ref")
	d["custom_rules"] = []any{map[string]any{"type": "DOMAIN", "value": "demo.invalid", "target": "AI"}}
	idx := IndexForReview(d)
	read := func(string) []byte { t.Fatal("unexpected cache read"); return nil }
	run := func(rules ...ObservedRule) *RouteReview {
		p, a := CompareRoutes(context.Background(), d, "demo.invalid", false, read, nil, rules, idx)
		if p.Target != "AI" {
			t.Fatal(p)
		}
		return a
	}
	live := ObservedRule{Type: "DomainSuffix", Payload: "demo.invalid", Proxy: "DIRECT"}
	if a := run(live); a == nil || a.Target != "DIRECT" || a.Partial {
		t.Fatal(a)
	}
	if run() != nil {
		t.Fatal("missing controller treated as a hit")
	}
	if a := run(ObservedRule{Type: "RuleSet", Payload: "untrusted"}, live); a == nil || !a.Partial {
		t.Fatal("no cache evidence")
	}
	live.Extra.Disabled = true
	if run(live) != nil {
		t.Fatal("disabled rule")
	}
	live.Extra.Disabled = false
	live.Proxy = poolGroupPrefix + "private-name"
	if a := run(live); a == nil || a.Target != "" {
		t.Fatal("unknown target disclosed")
	}
}

func TestStreamMatchesLowMemoryCache(t *testing.T) {
	data := pbSite("LARGE", pbDomain(2, strings.Repeat("x", smallSite)))
	data = append(data, pbSite("DEMO", pbDomain(2, "demo.invalid"))...)
	want := []string{"demo", "large"}
	run := func(b []byte, stable bool) map[string][]domainMatcher {
		return streamMatches(context.Background(), func(fn func(io.Reader) bool) bool { return fn(bytes.NewReader(b)) && stable }, want, nil)
	}
	got := run(data, true)
	if len(got["demo"]) != 1 || len(got["large"]) != 0 || !reflect.DeepEqual(got, readCategories(data, want, smallSite)) {
		t.Fatal("different streamed result")
	}
	if len(run(data, false)) != 0 || len(run(append(data, 10, 127), true)) != 0 {
		t.Fatal("partial results retained")
	}
}

func TestLargeSiteLowMemoryInspection(t *testing.T) {
	d := fixtureDoc()
	delete(d, "personal_ref")
	d["custom_rules"] = []any{
		map[string]any{"type": "DOMAIN", "value": "api.example.org", "target": "DIRECT"},
		map[string]any{"type": "DOMAIN-SUFFIX", "value": "site.invalid", "target": "DIRECT"},
		map[string]any{"type": "DOMAIN", "value": "notexample.org", "target": "DIRECT"},
	}
	// A large category followed by a small one, crossing multiple buffers.
	big := pbSite("OPENAI", pbDomain(2, strings.Repeat("x", smallSite)), pbDomain(2, "EXAMPLE.ORG"), pbDomain(3, "sub.site.invalid"))
	data := append(big, pbSite("ANTHROPIC", pbDomain(3, "api.example.org"))...)
	stream := func(fn func(io.Reader) bool) bool { return fn(bytes.NewReader(data)) }
	noBuffer := func(string) []byte { t.Fatal("unexpected buffered read"); return nil }
	rows, partial := InspectLocalRules(context.Background(), d, true, noBuffer, stream)
	if !partial || rows[0].Kind != "conflict" || len(rows[0].Matches) != 2 || rows[1].Kind != "conflict" || rows[2].Kind == "conflict" {
		t.Fatal(rows)
	}
	for _, r := range rows {
		for _, m := range r.Matches {
			if m.Full {
				t.Fatal("partial cache treated as proof")
			}
		}
	}
	q, _ := CompareRoutes(context.Background(), d, "other.example.org", true, noBuffer, stream, nil, ReviewIndex{})
	if !q.Partial || q.Target != "AI" || q.Service != "openai" {
		t.Fatal(q)
	}
	for _, raw := range [][]byte{data[:len(big)-1], append(data, 10, 128)} {
		s := func(fn func(io.Reader) bool) bool { return fn(bytes.NewReader(raw)) }
		if len(streamMatches(context.Background(), s, []string{"openai"}, []domainMatcher{{'f', "api.example.org"}})) != 0 {
			t.Fatal("truncated file retained")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if len(streamMatches(ctx, stream, []string{"openai"}, nil)) != 0 {
		t.Fatal("cancellation")
	}
}
