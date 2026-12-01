package compiler

import (
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// R-1 PR-DNS: the v4 dns section follows the landing groups. Synthetic
// fixtures only (no real host or token).

func dnsText(t *testing.T, doc map[string]any) string {
	t.Helper()
	return string(mustCompile(t, mustV4(t, doc)).text)
}

// policyOf returns the rendered nameserver-policy values of one key.
func policyOf(t *testing.T, m *model, key string) []string {
	t.Helper()
	for _, p := range m.dns.policy {
		if p.key == key {
			return p.vals
		}
	}
	return nil
}

func reparseText(t *testing.T, text string) *model {
	t.Helper()
	root, err := policy.ParseBoundedYAML([]byte(text), policy.MaxRuntimePolicyBytes, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := modelFromYAML(root)
	if !ok {
		t.Fatal("reparse")
	}
	return m
}

func reread(t *testing.T, text string) *model {
	t.Helper()
	m := reparseText(t, text)
	if !m.dns.present {
		t.Fatal("dns section not re-read")
	}
	return m
}

func TestDNSPositiveShape(t *testing.T) {
	text := dnsText(t, fixtureDoc())
	m := reread(t, text)
	remote := func(g string) []string {
		return []string{"https://1.1.1.1/dns-query#" + g, "https://8.8.8.8/dns-query#" + g}
	}
	// Default nameserver follows Proxies, no fallback, respect-rules false.
	if !sameList(m.dns.nameserver, remote(gProxies)) || m.dns.fallback || m.dns.respect != "false" ||
		!strings.Contains(text, "\n  respect-rules: false\n") || strings.Count(text, "respect-rules:") != 1 {
		t.Fatalf("default nameserver / respect-rules: %+v", m.dns)
	}
	// Business groups: 1.1.1.1 / 8.8.8.8 #<group>, emoji names written as-is (R1).
	for key, g := range map[string]string{
		"rule-set:openai_domain,anthropic_domain":              gAI,
		"rule-set:paypal_domain":                               gHQ,
		"rule-set:youtube_domain":                              gYouTube,
		"rule-set:netflix_domain":                              gNetflix,
		"rule-set:spotify_domain":                              gStream,
		"rule-set:github_domain,google_domain,telegram_domain": gProxies,
	} {
		if !sameList(policyOf(t, m, key), remote(g)) {
			t.Fatalf("%s: %v", key, policyOf(t, m, key))
		}
	}
	if !strings.Contains(text, `- "https://1.1.1.1/dns-query#🤖 AI专用"`) || strings.Contains(text, "%") {
		t.Fatal("emoji group name must be emitted raw, never percent-encoded")
	}
	// Direct-first (R5=B) and the domestic key (R4): domestic DoH, no suffix.
	for _, key := range []string{"rule-set:microsoft_domain,apple_domain", "rule-set:cn_domain,private_domain,bilibili_domain"} {
		if !sameList(policyOf(t, m, key), dnsDomestic) {
			t.Fatalf("%s must use the domestic DoH: %v", key, policyOf(t, m, key))
		}
	}
	// R3/R8: default, proxy-server and direct nameservers are IP DoH, no '#'.
	for _, l := range [][]string{m.dns.defaultNS, m.dns.proxyServer, m.dns.direct} {
		if !sameList(l, dnsDomestic) {
			t.Fatalf("domestic list: %v", l)
		}
	}
	// Unchanged skeleton keys.
	for _, want := range []string{"  enhanced-mode: fake-ip\n", "\n  ipv6: true\n", "  direct-nameserver-follow-policy: false\n", "geosite", "ads_domain"} {
		if want == "geosite" {
			if strings.Contains(text[strings.Index(text, "nameserver-policy"):strings.Index(text, "\nproxies:")], "geosite:") {
				t.Fatal("policy must not depend on GeoSite.dat")
			}
			continue
		}
		if want == "ads_domain" {
			if strings.Contains(text[strings.Index(text, "nameserver-policy"):strings.Index(text, "\nproxies:")], want) {
				t.Fatal("REJECT targets get no policy key")
			}
			continue
		}
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if fs := checkModel(m, newPlan(fixtureDoc()).expectOf(), ""); hasFail(fs) {
		t.Fatalf("re-read must pass the DNS invariants: %v", fs)
	}
}

// Golden dns tail (text snapshot of the default fixture, standard profile).
func TestDNSSnapshot(t *testing.T) {
	text := dnsText(t, fixtureDoc())
	got := text[strings.Index(text, "  respect-rules:"):strings.Index(text, "\n\nproxies:")]
	want := `  respect-rules: false
  default-nameserver:
    - "https://223.5.5.5/dns-query"
    - "https://1.12.12.12/dns-query"
  proxy-server-nameserver:
    - "https://223.5.5.5/dns-query"
    - "https://1.12.12.12/dns-query"
  direct-nameserver:
    - "https://223.5.5.5/dns-query"
    - "https://1.12.12.12/dns-query"
  direct-nameserver-follow-policy: false
  nameserver-policy:
    "+.lan":
      - "system"
    "+.local":
      - "system"
    "+.home.arpa":
      - "system"
    "+.arpa":
      - "system"
    "rule-set:openai_domain,anthropic_domain":
      - "https://1.1.1.1/dns-query#🤖 AI专用"
      - "https://8.8.8.8/dns-query#🤖 AI专用"
    "rule-set:paypal_domain":
      - "https://1.1.1.1/dns-query#💎 高质量IP专用"
      - "https://8.8.8.8/dns-query#💎 高质量IP专用"
    "rule-set:youtube_domain":
      - "https://1.1.1.1/dns-query#YouTube"
      - "https://8.8.8.8/dns-query#YouTube"
    "rule-set:netflix_domain":
      - "https://1.1.1.1/dns-query#Netflix"
      - "https://8.8.8.8/dns-query#Netflix"
    "rule-set:spotify_domain":
      - "https://1.1.1.1/dns-query#海外流媒体"
      - "https://8.8.8.8/dns-query#海外流媒体"
    "rule-set:github_domain,google_domain,telegram_domain":
      - "https://1.1.1.1/dns-query#Proxies"
      - "https://8.8.8.8/dns-query#Proxies"
    "rule-set:microsoft_domain,apple_domain":
      - "https://223.5.5.5/dns-query"
      - "https://1.12.12.12/dns-query"
    "rule-set:cn_domain,private_domain,bilibili_domain":
      - "https://223.5.5.5/dns-query"
      - "https://1.12.12.12/dns-query"
  nameserver:
    - "https://1.1.1.1/dns-query#Proxies"
    - "https://8.8.8.8/dns-query#Proxies"`
	if got != want {
		t.Fatalf("dns snapshot changed:\n%s", got)
	}
}

func TestDNSMinimalProfileDropsUndeclaredSets(t *testing.T) {
	for _, prof := range []string{"minimal", "no_adblock"} {
		doc := fixtureDoc()
		doc["general"].(map[string]any)["rule_profile"] = prof
		m := reread(t, dnsText(t, doc))
		keys := []string{}
		for _, p := range m.dns.policy {
			keys = append(keys, p.key)
			if s, ok := strings.CutPrefix(p.key, "rule-set:"); ok {
				for _, n := range strings.Split(s, ",") {
					if m.ruleSets[n] != "domain" {
						t.Fatalf("%s: policy references undeclared %s", prof, n)
					}
				}
			}
		}
		stream := strings.Contains(strings.Join(keys, "|"), "youtube_domain")
		if stream != (prof != "minimal") || len(keys) != map[string]int{"minimal": 9, "no_adblock": 12}[prof] {
			t.Fatalf("%s policy keys: %v", prof, keys)
		}
	}
}

// Every generated group name survives Mihomo's '#' fragment parse
// (config.go: split on '&', a part without '=' is the proxy name, the
// last one wins) unchanged; mirrored here with strings only.
func TestDNSGroupNamesRoundTripFragment(t *testing.T) {
	doc := fixtureDoc()
	doc["self_nodes"] = append(doc["self_nodes"].([]any),
		map[string]any{"id": "jp1", "region": "JP", "node_ref": "node_hk", "mode": "direct", "via": nil})
	m := newPlan(mustV4(t, doc).Intent.Doc).build()
	for _, g := range m.groups {
		name := ""
		for _, part := range strings.Split(g.name, "&") {
			if !strings.Contains(part, "=") {
				name = part
			}
		}
		if name != g.name || strings.ContainsAny(g.name, dnsFragBad+"\n") {
			t.Fatalf("group %q does not round-trip as a DNS fragment", g.name)
		}
	}
}

// ---- reject tests: every DNS invariant fails the compile model ----

func dnsBase(t *testing.T) (*model, expect) {
	m, e := baseModel(t)
	if !m.dns.present {
		t.Fatal("base model has no dns")
	}
	return m, e
}

func setPolicy(m *model, key string, vals ...string) {
	for i := range m.dns.policy {
		if m.dns.policy[i].key == key {
			m.dns.policy[i].vals = vals
			return
		}
	}
	m.dns.policy = append(m.dns.policy, dnsPolicy{key, vals})
}

func TestDNSRejects(t *testing.T) {
	ai := "rule-set:openai_domain,anthropic_domain"
	cases := []struct {
		name, code string
		mut        func(m *model)
	}{
		{"suffix names a missing group", "dns_target", func(m *model) {
			setPolicy(m, ai, "https://1.1.1.1/dns-query#NoSuchGroup")
		}},
		{"suffix is a node, not a generated group", "dns_target", func(m *model) {
			m.dns.nameserver = []string{"https://1.1.1.1/dns-query#HK-Self-Direct-hk1"}
		}},
		{"suffix carries &", "dns_target", func(m *model) {
			setPolicy(m, ai, "https://1.1.1.1/dns-query#"+gAI+"&x")
		}},
		{"suffix carries %", "dns_target", func(m *model) { m.dns.nameserver = []string{"https://1.1.1.1/dns-query#Prox%69es"} }},
		{"suffix carries =", "dns_target", func(m *model) { m.dns.nameserver = []string{"https://1.1.1.1/dns-query#ecs=1"} }},
		{"suffix carries #", "dns_target", func(m *model) { m.dns.nameserver = []string{"https://1.1.1.1/dns-query#Proxies#x"} }},
		{"group name with &", "dns_group_name", func(m *model) { m.groups[m.gidx[gNoMatch]].name = "A&B" }},
		{"group name with =", "dns_group_name", func(m *model) { m.groups[m.gidx[gNoMatch]].name = "A=B" }},
		{"group name with %", "dns_group_name", func(m *model) { m.groups[m.gidx[gNoMatch]].name = "A%20B" }},
		{"group name with #", "dns_group_name", func(m *model) { m.groups[m.gidx[gNoMatch]].name = "A#B" }},
		{"policy references an undeclared rule-set", "dns_ruleset", func(m *model) {
			delete(m.ruleSets, "netflix_domain")
		}},
		{"policy references an ipcidr rule-set", "dns_ruleset", func(m *model) {
			setPolicy(m, "rule-set:telegram_ip", "https://1.1.1.1/dns-query#Proxies")
		}},
		{"policy references a geosite key", "dns_ruleset", func(m *model) {
			setPolicy(m, "geosite:cn", dnsDomestic...)
		}},
		{"fallback present", "dns_fallback", func(m *model) { m.dns.fallback = true }},
		{"respect-rules true", "dns_respect_rules", func(m *model) { m.dns.respect = "true" }},
		{"proxy-server-nameserver suffix", "dns_suffix", func(m *model) {
			m.dns.proxyServer = []string{"https://223.5.5.5/dns-query#DIRECT"}
		}},
		{"direct-nameserver suffix", "dns_suffix", func(m *model) {
			m.dns.direct = []string{"https://223.5.5.5/dns-query#DIRECT"}
		}},
		{"default-nameserver suffix", "dns_suffix", func(m *model) {
			m.dns.defaultNS = []string{"https://223.5.5.5/dns-query#Proxies"}
		}},
		{"direct-first group binds overseas DoH", "dns_direct_first", func(m *model) {
			setPolicy(m, "rule-set:microsoft_domain,apple_domain", "https://1.1.1.1/dns-query#"+gDirect1st)
		}},
		{"direct-first group binds overseas DoH without suffix", "dns_direct_first", func(m *model) {
			setPolicy(m, "rule-set:cn_domain,private_domain,bilibili_domain", "https://1.1.1.1/dns-query")
		}},
		{"business key without suffix", "dns_binding", func(m *model) { setPolicy(m, ai, "https://1.1.1.1/dns-query") }},
		{"business key bound to another group", "dns_binding", func(m *model) {
			setPolicy(m, ai, "https://1.1.1.1/dns-query#"+gProxies)
		}},
		{"nameserver empty", "dns_target", func(m *model) { m.dns.nameserver = nil }},
		{"nameserver DIRECT", "dns_target", func(m *model) { m.dns.nameserver = []string{"https://1.1.1.1/dns-query#DIRECT"} }},
		{"dns missing", "dns_missing", func(m *model) { m.dns = dnsModel{} }},
	}
	for _, c := range cases {
		m, e := dnsBase(t)
		c.mut(m)
		fs := checkModel(m, e, "")
		if !codesOf(fs)[c.code] {
			t.Fatalf("%s: want %s, got %v", c.name, c.code, fs)
		}
	}
}

// A compile whose text fails a DNS invariant is refused (CompileError, no
// Validated, so nothing can be staged): a skeleton that brings its own
// fallback fails the I-5 re-read; a skeleton without the dns-policy marker
// fails rendering.
func TestDNSCompileRefusesBadSkeletonDNS(t *testing.T) {
	md := mustV4(t, fixtureDoc())
	sk := strings.Replace(string(skeleton(t)), "  # @homenet:dns-policy@\n", "  fallback:\n    - \"https://192.0.2.53/dns-query\"\n  # @homenet:dns-policy@\n", 1)
	_, err := Compile(md, []byte(sk))
	wantCode(t, err, "i5_dns_fallback")
	sk = strings.Replace(string(skeleton(t)), "  # @homenet:dns-policy@\n", "", 1)
	_, err = Compile(md, []byte(sk))
	wantCode(t, err, "render")
}

func TestI5DNSTamperFailsRecheck(t *testing.T) {
	text, e, rules := compiledText(t)
	cases := map[string]func(string) string{
		"i5_dns_target": func(s string) string {
			return strings.Replace(s, `#🤖 AI专用"`, `#🤖 AI&专用"`, 1)
		},
		"i5_dns_ruleset": func(s string) string {
			return strings.Replace(s, `"rule-set:paypal_domain":`, `"rule-set:paypal_domain,missing_domain":`, 1)
		},
		"i5_dns_fallback": func(s string) string {
			return strings.Replace(s, "  nameserver:\n", "  fallback:\n    - \"https://192.0.2.53/dns-query\"\n  nameserver:\n", 1)
		},
		"i5_dns_suffix": func(s string) string {
			return strings.Replace(s, "  proxy-server-nameserver:\n    - \"https://223.5.5.5/dns-query\"", "  proxy-server-nameserver:\n    - \"https://223.5.5.5/dns-query#DIRECT\"", 1)
		},
		"i5_dns_direct_first": func(s string) string {
			return strings.Replace(s, "\"rule-set:microsoft_domain,apple_domain\":\n      - \"https://223.5.5.5/dns-query\"",
				"\"rule-set:microsoft_domain,apple_domain\":\n      - \"https://1.1.1.1/dns-query#直连优先\"", 1)
		},
	}
	for code, mut := range cases {
		bad := mut(text)
		if bad == text {
			t.Fatalf("%s: mutation did not apply", code)
		}
		mustFind(t, recheck([]byte(bad), e, rules), code)
	}
}

// ---- runtime drift (R6) ----

func TestVerifyRuntimeDNSDrift(t *testing.T) {
	md := mustV4(t, fixtureDoc())
	text := string(mustCompile(t, md).text)
	if fs := verifyPair(t, md, text, text, false); FailCodes(fs) != "" {
		t.Fatalf("identical: %s", FailCodes(fs))
	}
	// OpenClash rewrites that must be tolerated.
	tolerated := map[string]func(string) string{
		"listen": func(s string) string {
			return strings.Replace(s, "  listen: 127.0.0.1:7874\n", "  listen: 0.0.0.0:7874\n", 1)
		},
		"fake-ip-filter": func(s string) string {
			return strings.Replace(s, "    - \"*.lan\"\n", "    - \"*.lan\"\n    - \"+.extra.invalid\"\n", 1)
		},
		"use-hosts": func(s string) string {
			return strings.Replace(s, "  enable: true\n  listen:", "  enable: true\n  use-hosts: true\n  listen:", 1)
		},
		"ipv6": func(s string) string { return strings.Replace(s, "\n  ipv6: true\n", "\n  ipv6: false\n", 1) },
		"proxy-server-nameserver appended": func(s string) string {
			return strings.Replace(s, "  proxy-server-nameserver:\n", "  proxy-server-nameserver:\n    - \"https://1.1.1.1/dns-query#Proxies\"\n", 1)
		},
		"proxy-server-nameserver suffixed": func(s string) string {
			return strings.Replace(s, "  proxy-server-nameserver:\n    - \"https://223.5.5.5/dns-query\"", "  proxy-server-nameserver:\n    - \"https://223.5.5.5/dns-query#DIRECT\"", 1)
		},
	}
	for name, f := range tolerated {
		run := f(text)
		if run == text {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if fs := verifyPair(t, md, text, run, false); FailCodes(fs) != "" {
			t.Fatalf("%s must be tolerated, got %s", name, FailCodes(fs))
		}
	}
	drift := map[string]func(string) string{
		"nameserver-policy value": func(s string) string {
			return strings.Replace(s, "      - \"https://1.1.1.1/dns-query#💎 高质量IP专用\"", "      - \"https://1.1.1.1/dns-query#Proxies\"", 1)
		},
		"nameserver-policy key dropped": func(s string) string {
			return strings.Replace(s, "    \"+.arpa\":\n      - \"system\"\n", "", 1)
		},
		"nameserver": func(s string) string {
			return strings.Replace(s, "  nameserver:\n    - \"https://1.1.1.1/dns-query#Proxies\"", "  nameserver:\n    - \"https://9.9.9.9/dns-query#Proxies\"", 1)
		},
		"default-nameserver": func(s string) string {
			return strings.Replace(s, "  default-nameserver:\n    - \"https://223.5.5.5/dns-query\"", "  default-nameserver:\n    - \"https://192.0.2.53/dns-query\"", 1)
		},
		"direct-nameserver": func(s string) string {
			return strings.Replace(s, "  direct-nameserver:\n    - \"https://223.5.5.5/dns-query\"\n", "  direct-nameserver:\n", 1)
		},
		"respect-rules": func(s string) string {
			return strings.Replace(s, "  respect-rules: false\n", "  respect-rules: true\n", 1)
		},
		"fallback reintroduced": func(s string) string {
			return strings.Replace(s, "  nameserver:\n", "  fallback:\n    - \"https://192.0.2.53/dns-query\"\n  nameserver:\n", 1)
		},
	}
	for name, f := range drift {
		run := f(text)
		if run == text {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if fs := verifyPair(t, md, text, run, false); !strings.Contains(FailCodes(fs), "runtime_drift@dns") {
			t.Fatalf("%s: want runtime_drift@dns, got %q", name, FailCodes(fs))
		}
	}
}
