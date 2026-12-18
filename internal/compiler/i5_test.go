package compiler

import (
	"strings"
	"testing"
)

// I-5: a generated text tampered after the in-memory check must fail the
// bounded re-parse re-check.

func compiledText(t *testing.T) (string, expect, []string) {
	md := mustV4(t, fixtureDoc())
	p := newPlan(md.Intent.Doc)
	m := p.build()
	rules := p.rules(md.Intent.Doc, personalList(md.Intent.Doc, md.Vault))
	m.setRules(rules, false) // PR-DNS: also derives ruleSets + dns
	b, err := renderBlock(p, m, md.Vault, md.Intent.Doc, string(skeleton(t)), "")
	if err != nil {
		t.Fatal(err)
	}
	if fs := recheck(b, p.expectOf(), m.rules); hasFail(fs) {
		t.Fatalf("clean text must pass I-5: %v", fs)
	}
	return string(b), p.expectOf(), m.rules
}

func TestI5TamperedTextFailsRecheck(t *testing.T) {
	text, e, rules := compiledText(t)
	cases := map[string]func(string) string{
		"i5_i3_relay_dialer": func(s string) string {
			return strings.Replace(s, `dialer-proxy: "🚀 标准前置"`, `dialer-proxy: "🛡️ 自建中转"`, 1)
		},
		"i5_i1_include_all": func(s string) string {
			return strings.Replace(s, "    type: url-test\n", "    type: url-test\n    include-all-proxies: true\n", 1)
		},
		"i5_provider_filter": func(s string) string {
			return strings.Replace(s, `exclude-filter: "(?i)Self-(Direct|Relay)-"`, `exclude-filter: "x"`, 1)
		},
		"i5_rules_drift": func(s string) string {
			return strings.Replace(s, `- "RULE-SET,ads_domain,REJECT"`, `- "RULE-SET,ads_domain,DIRECT"`, 1)
		},
		"i5_reparse": func(s string) string { return s + "\nx: &a [1]\ny: *a\n" },
	}
	for code, mut := range cases {
		bad := mut(text)
		if bad == text {
			t.Fatalf("%s: mutation did not apply", code)
		}
		mustFind(t, recheck([]byte(bad), e, rules), code)
	}
}

func TestI5RecheckRejectsAliasBombAndDuplicateKeys(t *testing.T) {
	_, e, rules := compiledText(t)
	mustFind(t, recheck([]byte("a: 1\na: 2\n"), e, rules), "i5_reparse")
	mustFind(t, recheck([]byte("- 1\n"), e, rules), "i5_reparse")
}

func TestCompileRefusesIncludeAllInSkeleton(t *testing.T) {
	md := mustV4(t, fixtureDoc())
	sk := strings.Replace(string(skeleton(t)), "mode: rule\n", "mode: rule\ninclude-all: true\n", 1)
	_, err := Compile(md, []byte(sk))
	wantCode(t, err, "render")
	sk = string(skeleton(t)) + "\nproxy-groups: []\n"
	_, err = Compile(md, []byte(sk))
	wantCode(t, err, "render")
}

func TestCompileRefusesNonV4Mode(t *testing.T) {
	if _, err := Compile(Mode{Kind: ModeUnmanaged}, skeleton(t)); err != ErrInvalidIntent {
		t.Fatal(err)
	}
	if _, err := Compile(Mode{Kind: ModeInvalid}, skeleton(t)); err != ErrInvalidIntent {
		t.Fatal(err)
	}
}
