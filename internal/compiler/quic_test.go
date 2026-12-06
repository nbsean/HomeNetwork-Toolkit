package compiler

import (
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// T-CLIENT-QUIC (E2, homenet 1.0.0-20): every compiled v4 config refuses
// UDP/443 as rule 0, like the v3 template, so native clients (QUIC/HTTP3
// first) fall back to TCP instead of blackholing on fake-ip. The rule must
// sit before the first proxy-group rule and before MATCH, and no explicit
// LAN/loopback DIRECT rule may precede it (v3 order: REJECT first; UDP/443
// to a LAN host is refused there too).
func TestCompileQUICRejectIsRuleZero(t *testing.T) {
	for _, profile := range []string{"standard", "no_adblock", "minimal"} {
		doc := fixtureDoc()
		doc["general"].(map[string]any)["rule_profile"] = profile
		v := mustCompile(t, mustV4(t, doc))
		root, err := policy.ParseBoundedYAML(v.text, policy.MaxRuntimePolicyBytes, 0)
		if err != nil {
			t.Fatal(err)
		}
		m, ok := modelFromYAML(root)
		if !ok || len(m.rules) < 2 {
			t.Fatalf("%s: reparse failed", profile)
		}
		if m.rules[0] != "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT" {
			t.Fatalf("%s: rule 0 = %q", profile, m.rules[0])
		}
		if strings.Count(string(v.text), "DST-PORT,443") != 1 {
			t.Fatalf("%s: QUIC reject must be emitted exactly once", profile)
		}
		firstGroup, match := -1, -1
		for i, r := range m.rules {
			tgt := ruleTarget(r)
			if strings.HasPrefix(r, "MATCH,") {
				match = i
			}
			if firstGroup < 0 && tgt != "DIRECT" && tgt != "REJECT" {
				firstGroup = i
			}
			if i > 0 && strings.Contains(r, "DST-PORT,443") {
				t.Fatalf("%s: second UDP/443 rule at %d", profile, i)
			}
		}
		if firstGroup <= 0 || match != len(m.rules)-1 {
			t.Fatalf("%s: first proxy-group rule %d, MATCH %d", profile, firstGroup, match)
		}
		// No LAN/loopback DIRECT rule precedes it (v3 order: REJECT first,
		// the LAN rules still match every non-UDP/443 flow).
		for _, lan := range []string{"RULE-SET,private_domain,DIRECT", "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"} {
			if i := indexOf(m.rules, lan); i <= 0 {
				t.Fatalf("%s: %s at %d", profile, lan, i)
			}
		}
		if v.Stats().Rules["ops_custom"] != 4 { // v2.1.0: + the inner download rule
			t.Fatalf("%s: stats ops_custom = %d, want 2 custom + quicReject + innerDownload", profile, v.Stats().Rules["ops_custom"])
		}
	}
}

// The checker reads the target of an AND rule past its ((...)) payload:
// REJECT is known, an unknown policy is still refused.
func TestRuleTargetLogicalRule(t *testing.T) {
	if got := ruleTarget(quicReject); got != "REJECT" {
		t.Fatalf("ruleTarget(quicReject) = %q", got)
	}
	if got := ruleTarget("AND,((NETWORK,UDP),(DST-PORT,443)),Proxies,no-resolve"); got != "Proxies" {
		t.Fatalf("got %q", got)
	}
	m, e := baseModel(t)
	m.rules = []string{"AND,((NETWORK,UDP),(DST-PORT,443)),NoSuchGroup", "MATCH,NO-MATCH"}
	mustFind(t, checkModel(m, e, ""), "rule_target")
	m.rules = []string{quicReject, "MATCH,NO-MATCH"}
	for _, f := range checkModel(m, e, "") {
		if strings.HasPrefix(f.Code, "rule_") {
			t.Fatalf("quicReject refused: %v", f)
		}
	}
}

// ruleTarget parses only AND logical rules (the one v4 emits is quicReject;
// intent rejects type: AND). A malformed AND rule without the closing "))",
// or an OR / NOT rule (deliberately unsupported), takes the plain-rule path:
// its 3rd comma field is a payload fragment, never a policy, so the checker
// refuses it with rule_target. Well-formed AND rules with a known target pass.
func TestRuleTargetMalformedLogicalRuleFails(t *testing.T) {
	m, e := baseModel(t)
	for _, tc := range []struct {
		rule string
		ok   bool
	}{
		{"AND,((NETWORK,UDP),(DST-PORT,443),REJECT", false}, // missing ")"
		{"AND,(NETWORK,UDP),(DST-PORT,443)),REJECT", false}, // missing "("
		{"AND,((NETWORK,UDP),(DST-PORT,443)),NoSuchGroup", false},
		{"AND,((NETWORK,UDP),(DST-PORT,443)),", false},
		{"OR,((NETWORK,UDP),(DST-PORT,443)),REJECT", false},
		{"NOT,((DST-PORT,443)),REJECT", false},
		{"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", true},
		{"AND,((NETWORK,TCP),(DST-PORT,8443)),DIRECT", true},
	} {
		m.rules = []string{tc.rule, "MATCH,NO-MATCH"}
		fs := checkModel(m, e, "")
		if got := codesOf(fs)["rule_target"]; got == tc.ok {
			t.Fatalf("%s: rule_target = %v, want %v (%v)", tc.rule, got, !tc.ok, fs)
		}
		if tc.ok {
			for _, f := range fs {
				if strings.HasPrefix(f.Code, "rule_") {
					t.Fatalf("%s refused: %v", tc.rule, f)
				}
			}
		}
	}
	if got := ruleTarget("AND,((NETWORK,UDP),(DST-PORT,443),REJECT"); got != "UDP)" {
		t.Fatalf("malformed AND target = %q, want the plain-rule 3rd field", got)
	}
}

func indexOf(l []string, s string) int {
	for i, x := range l {
		if x == s {
			return i
		}
	}
	return -1
}
