// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v1.6.0 PR C: adoption of an existing OpenClash configuration. The fixture
// has the shape of a hand-written vendor-router config: two subscriptions,
// self-hosted providers behind a dialer-proxy override, provider-scoped
// region groups, RULE-SET rules over third-party providers, plain rules and
// two listeners. Every secret-like value is a canary that must never reach
// the report.

const (
	adCanaryHost = "canary-sub.invalid"
	adCanaryRule = "canary-rules.invalid"
	adCanaryDom  = "secretcorp.example"
	adCanaryIP   = "198.51.100.77"
	adCanaryPW   = "CanaryListenerPw-0001"
)

func adoptFixture() []byte {
	return []byte(`mixed-port: 7893
mode: rule
ipv6: true
external-controller: 0.0.0.0:9090
secret: canary-controller-secret
listeners:
  - name: in-ss
    type: shadowsocks
    port: 8848
    listen: 0.0.0.0
    cipher: 2022-blake3-chacha20-poly1305
    password: ` + adCanaryPW + `
  - name: in-socks
    type: socks
    port: 18848
    listen: 0.0.0.0
proxy-providers:
  FLOWER:
    type: http
    url: "https://` + adCanaryHost + `/flower?token=abc"
    path: ./proxy_provider/flower.yaml
    interval: 3600
  PRPR:
    type: http
    url: "https://` + adCanaryHost + `/prpr"
    path: ./proxy_provider/prpr.yaml
  SELF-HK:
    type: http
    url: "https://` + adCanaryHost + `/self"
    override:
      dialer-proxy: 前置-香港
proxy-groups:
  - name: Proxies
    type: select
    proxies: [南部落地代理, 全局FALLBACK]
  - name: AI专用
    type: select
    proxies: [香港-自建, 全局FALLBACK]
  - name: 高质量IP专用
    type: select
    proxies: [全局FALLBACK]
  - name: 直连优先
    type: select
    proxies: [DIRECT, 成本优化, Proxies]
  - name: 成本优化
    type: fallback
    proxies: [Proxies]
  - name: 流媒体-日本
    type: fallback
    proxies: [日本, 海外流媒体]
  - name: 海外流媒体
    type: select
    proxies: [Proxies, 日本]
  - name: Netflix
    type: select
    proxies: [Proxies]
  - name: 全局FALLBACK
    type: fallback
    proxies: [香港, 日本]
  - name: 香港-自建
    type: fallback
    use: [SELF-HK]
  - name: 南部落地代理
    type: fallback
    proxies: [香港-自建, 全局FALLBACK]
  - name: 香港
    type: fallback
    proxies: [HK-FLOWER-NODE, HK-PRPR-NODE]
  - name: 日本
    type: fallback
    proxies: [JP-FLOWER-NODE]
  - name: HK-FLOWER-NODE
    type: load-balance
    use: [FLOWER]
    filter: "(?i)港"
  - name: HK-PRPR-NODE
    type: url-test
    use: [PRPR]
    filter: "(?i)港"
  - name: JP-FLOWER-NODE
    type: url-test
    use: [FLOWER]
    filter: "(?i)日"
  - name: 前置-香港
    type: fallback
    proxies: [HK-FLOWER-NODE, HK-PRPR-NODE]
  - name: 中国
    type: select
    proxies: [DIRECT, Proxies]
  - name: NO-MATCH
    type: select
    proxies: [Proxies, DIRECT]
rule-providers:
  reject_non_ip_drop:
    type: http
    behavior: classical
    format: text
    interval: 43200
    url: "https://` + adCanaryRule + `/reject_drop.txt"
  ai_non_ip:
    type: http
    behavior: classical
    format: text
    interval: 43200
    url: "https://` + adCanaryRule + `/ai.txt"
  apple_cdn:
    type: http
    behavior: domain
    format: text
    interval: 43200
    url: "https://` + adCanaryRule + `/apple.txt"
  stream_jp_ip:
    type: http
    behavior: classical
    format: text
    interval: 43200
    url: "https://` + adCanaryRule + `/jp.txt"
  unused_set:
    type: http
    behavior: domain
    format: text
    url: "https://` + adCanaryRule + `/unused.txt"
rules:
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - DOMAIN-SUFFIX,` + adCanaryDom + `,DIRECT
  - PROCESS-NAME,agent-x,DIRECT
  - IP-CIDR,` + adCanaryIP + `/32,成本优化,no-resolve
  - RULE-SET,reject_non_ip_drop,REJECT-DROP
  - RULE-SET,ai_non_ip,AI专用
  - RULE-SET,apple_cdn,直连优先
  - RULE-SET,stream_jp_ip,流媒体-日本,no-resolve
  - DOMAIN-SUFFIX,cn-only.example,中国
  - DOMAIN,deep.example,南部落地代理
  - GEOSITE,netflix,Netflix
  - SRC-IP-CIDR,10.9.0.0/16,DIRECT
  - GEOSITE,cn,中国
  - GEOIP,CN,中国,no-resolve
  - MATCH,NO-MATCH
`)
}

func adoptInputFixture() AdoptInput {
	run := strings.Replace(string(adoptFixture()), "rules:\n", "  oc-cn-domain:\n    type: http\n    behavior: domain\n    url: \"https://x.invalid/a\"\nrules:\n", 1)
	return AdoptInput{Config: adoptFixture(), Running: []byte(run),
		UCI:   map[string]string{"router_self_proxy": "0", "enable_redirect_dns": "2", "enable_custom_dns": "1", "ipv6_enable": "1", "ipv6_dns": "1"},
		Hooks: AdoptHooks{OverwriteLines: 8, DNSServers: 4, DnsmasqServers: 0}}
}

func TestAdoptMapsRuleSetsRulesAndSubscriptions(t *testing.T) {
	ad := Adopt(adoptInputFixture())
	if len(ad.Errors) > 0 {
		t.Fatalf("errors: %v", ad.Errors)
	}
	// subscriptions: FLOWER standard (first provider of the first scoped chain), PRPR fallback, SELF-HK blocker
	airports := ad.Doc["airports"].([]any)
	if len(airports) != 2 || airports[0].(map[string]any)["label"] != "FLOWER" || airports[0].(map[string]any)["role"] != "standard" {
		t.Fatalf("airports = %v", airports)
	}
	// rule sets carried in source order (unused one not carried)
	rs := ad.Doc["rule_sets"].([]any)
	var ids []string
	for _, r := range rs {
		ids = append(ids, r.(map[string]any)["id"].(string))
	}
	if strings.Join(ids, ",") != "reject_non_ip_drop,ai_non_ip,apple_cdn,stream_jp_ip" {
		t.Fatalf("rule sets = %v", ids)
	}
	// custom rules in source order with mapped targets
	var got []string
	for _, r := range ad.Doc["custom_rules"].([]any) {
		m := r.(map[string]any)
		got = append(got, m["type"].(string)+","+m["value"].(string)+","+m["target"].(string))
	}
	want := []string{"DOMAIN-SUFFIX," + adCanaryDom + ",DIRECT", "PROCESS-NAME,agent-x,DIRECT", "IP-CIDR," + adCanaryIP + "/32,LOW_COST",
		"RULE-SET,reject_non_ip_drop,REJECT", "RULE-SET,ai_non_ip,AI", "RULE-SET,apple_cdn,DIRECT_FIRST", "RULE-SET,stream_jp_ip,STREAM",
		"DOMAIN-SUFFIX,cn-only.example,CHINA", "GEOSITE,netflix,NETFLIX"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("custom rules\n got %v\nwant %v", got, want)
	}
	g := ad.Doc["general"].(map[string]any)
	if g["ipv6"] != true || g["find_process_mode"] != "strict" {
		t.Fatalf("general = %v", g)
	}
	// drops: self-hosted provider (blocker), self-hosted group target rule, SRC-IP-CIDR, listeners
	rep := ad.Report
	codes := map[string]string{}
	for _, d := range rep["drops"].([]any) {
		m := d.(map[string]any)
		codes[m["id"].(string)] = m["severity"].(string) + ":" + m["code"].(string)
	}
	for id, w := range map[string]string{"provider:SELF-HK": "blocker:self_hosted_cache_missing", "rule:10": "signoff:unmapped_target",
		"rule:12": "signoff:unsupported_type", "listeners": "signoff:recreate_after_cutover"} {
		if codes[id] != w {
			t.Fatalf("drop %s = %q, want %q (all %v)", id, codes[id], w, codes)
		}
	}
	if rep["blockers"] != float64(1) {
		t.Fatalf("blockers = %v", rep["blockers"])
	}
	inv := rep["invariants"].(map[string]any)
	if inv["router_self_proxy_ok"] != true || inv["enable_redirect_dns_ok"] != true {
		t.Fatalf("invariants = %v", inv)
	}
	so := strings.Join(toStrings(rep["signoff"]), ",")
	if so != "custom_dns_disabled,custom_overwrite_disabled,sensitive_not_isolated" {
		t.Fatalf("signoff = %s", so)
	}
}

func TestAdoptReportNeverLeaks(t *testing.T) {
	ad := Adopt(adoptInputFixture())
	b, err := json.Marshal(ad.Report)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, bad := range []string{adCanaryHost, adCanaryRule, adCanaryDom, adCanaryIP, adCanaryPW, "canary-controller-secret", "https://", "token=", "cn-only.example", "deep.example"} {
		if strings.Contains(s, bad) {
			t.Fatalf("report leaks %q", bad)
		}
	}
	if !strings.Contains(s, `"match":"domain(len 18)"`) || !strings.Contains(s, `"match":"cidr/32"`) || !strings.Contains(s, `"match":"private cidr/16"`) {
		t.Fatalf("value classes missing: %s", s)
	}
	if !strings.Contains(s, `"name":"oc-cn-domain","status":"injected"`) {
		t.Fatalf("injected provider missing: %s", s)
	}
	c1, c2 := ad.Report["confirm"], Adopt(adoptInputFixture()).Report["confirm"]
	if c1 == "" || c1 != c2 {
		t.Fatalf("confirm must be stable: %v %v", c1, c2)
	}
}

// v2.0.0: the stock OpenClash values are not blockers. enable_redirect_dns
// is a managed key (the cutover writes 2, shown in uci_diff);
// router_self_proxy is never written and is reported as a sign-off item.
func TestAdoptInvariantsAreSignoffNotBlockers(t *testing.T) {
	in := adoptInputFixture()
	in.UCI["router_self_proxy"] = "1"
	in.UCI["enable_redirect_dns"] = "1"
	ad := Adopt(in)
	if ad.Report["blockers"] != float64(1) { // only the fixture self-hosted cache blocker
		t.Fatalf("blockers = %v drops %v", ad.Report["blockers"], ad.Report["drops"])
	}
	if !strings.Contains(strings.Join(toStrings(ad.Report["signoff"]), ","), "router_self_proxy_kept") {
		t.Fatalf("signoff = %v", ad.Report["signoff"])
	}
	found := false
	for _, d := range ad.Report["uci_diff"].([]any) {
		m := d.(map[string]any)
		found = found || (m["key"] == "enable_redirect_dns" && m["to"] == "2")
	}
	if !found {
		t.Fatalf("uci_diff must set enable_redirect_dns=2: %v", ad.Report["uci_diff"])
	}
}

// TestAdoptedIntentValidatesAndCompiles: with the self-hosted blocker
// resolved (provider removed) the adopted plan is a valid v4 intent that
// compiles.
func TestAdoptedIntentValidatesAndCompiles(t *testing.T) {
	ad := Adopt(adoptInputFixture())
	st := vault.New()
	for _, c := range ad.Creds {
		if err := st.Put(c.Ref, c.Cred, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatalf("cred %s: %v", c.Ref, err)
		}
	}
	res := intent.Validate(ad.Doc, st)
	if len(res.Errors) > 0 {
		t.Fatalf("adopted intent invalid: %v", res.Errors)
	}
	dir := t.TempDir()
	if err := vault.Save(dir, st); err != nil {
		t.Fatal(err)
	}
	if err := intent.Save(dir, res.Doc, 1); err != nil {
		t.Fatal(err)
	}
	md := DetectMode(dir)
	v := mustCompile(t, md)
	text := string(v.text)
	for _, want := range []string{`"RULE-SET,u-ai_non_ip,🤖 AI专用"`, `"RULE-SET,u-stream_jp_ip,海外流媒体,no-resolve"`, "u-apple_cdn:", "ipv6: true"} {
		if !strings.Contains(text, want) {
			t.Fatalf("compiled text missing %q", want)
		}
	}
}

func toStrings(x any) []string {
	var out []string
	switch v := x.(type) {
	case []string:
		return v
	case []any:
		for _, e := range v {
			out = append(out, e.(string))
		}
	}
	return out
}
