// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v2.0.0: adoption of ordinary OpenClash setups (no self-hosted nodes, the
// community group names, the stock OpenClash UCI defaults). Each fixture
// must adopt with 0 blockers into a valid intent that compiles. Synthetic
// values only (.invalid hosts, TEST-NET addresses).

// genericACL4SSR: one airport proxy-provider, ACL4SSR / subconverter style
// groups (🚀 节点选择, ♻️ 自动选择, 🎯 全球直连, 🛑 全球拦截, 🐟 漏网之鱼, region
// groups), GEOIP / GEOSITE / DOMAIN rules and MATCH to the catch-all group.
const genericACL4SSR = `mixed-port: 7890
mode: rule
proxy-providers:
  my-airport:
    type: http
    url: "https://airport.example.invalid/api/v1/client/subscribe?token=GENERIC-CANARY"
    path: ./proxy_provider/my-airport.yaml
    interval: 86400
    health-check: {enable: true, url: "https://www.gstatic.com/generate_204", interval: 300}
proxy-groups:
  - name: 🚀 节点选择
    type: select
    proxies: [♻️ 自动选择, 🇭🇰 香港节点, 🇯🇵 日本节点, 🇺🇸 美国节点, DIRECT]
  - name: ♻️ 自动选择
    type: url-test
    use: [my-airport]
    url: https://www.gstatic.com/generate_204
    interval: 300
  - name: 🇭🇰 香港节点
    type: url-test
    use: [my-airport]
    filter: "(?i)港|HK|Hong Kong"
  - name: 🇯🇵 日本节点
    type: url-test
    use: [my-airport]
    filter: "(?i)日本|JP|Japan"
  - name: 🇺🇸 美国节点
    type: url-test
    use: [my-airport]
    filter: "(?i)美|US|United States"
  - name: 📲 电报消息
    type: select
    proxies: [🚀 节点选择, 🇭🇰 香港节点, DIRECT]
  - name: 🎥 奈飞视频
    type: select
    proxies: [🚀 节点选择, 🇭🇰 香港节点]
  - name: 🎯 全球直连
    type: select
    proxies: [DIRECT, 🚀 节点选择]
  - name: 🛑 全球拦截
    type: select
    proxies: [REJECT, DIRECT]
  - name: 🐟 漏网之鱼
    type: select
    proxies: [🚀 节点选择, 🎯 全球直连]
rules:
  - DOMAIN-SUFFIX,lan,🎯 全球直连
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - DOMAIN-KEYWORD,adservice,🛑 全球拦截
  - DOMAIN-SUFFIX,telegram.org,📲 电报消息
  - IP-CIDR,91.108.4.0/22,📲 电报消息,no-resolve
  - GEOSITE,netflix,🎥 奈飞视频
  - DOMAIN-SUFFIX,example-cn.invalid,🎯 全球直连
  - GEOSITE,cn,🎯 全球直连
  - GEOIP,CN,🎯 全球直连
  - MATCH,🐟 漏网之鱼
`

// genericPlain: the classic hand-written / converter output: groups named
// PROXY / Auto / Fallback, one provider, MATCH,PROXY.
const genericPlain = `port: 7890
mode: rule
proxy-providers:
  provider1:
    type: http
    url: "https://sub.example.invalid/link/abc?clash=1"
    path: ./proxy_provider/provider1.yaml
    interval: 3600
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Auto, Fallback, DIRECT]
  - name: Auto
    type: url-test
    use: [provider1]
  - name: Fallback
    type: fallback
    use: [provider1]
rules:
  - DOMAIN-SUFFIX,google.com,PROXY
  - DOMAIN-KEYWORD,ads,REJECT
  - GEOIP,LAN,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
`

// genericInlineOnly: the subscription was already expanded into inline
// proxies (OpenClash subscription download without proxy-providers).
const genericInlineOnly = `mixed-port: 7890
mode: rule
proxies:
  - {name: "HK 01", type: ss, server: 203.0.113.11, port: 8388, cipher: aes-128-gcm, password: "INLINE-CANARY-1"}
  - {name: "JP 01", type: trojan, server: 203.0.113.12, port: 443, password: "INLINE-CANARY-2", sni: jp.example.invalid}
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK 01, JP 01, DIRECT]
rules:
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
`

// genericUCI is a stock OpenClash install: router_self_proxy=1 and
// enable_redirect_dns=1 are its shipped defaults.
func genericUCI() map[string]string {
	return map[string]string{"router_self_proxy": "1", "enable_redirect_dns": "1", "ipv6_enable": "0", "ipv6_dns": "0",
		"config_path": "/etc/openclash/config/airport.yaml"}
}

func adoptGeneric(t *testing.T, cfg string, uci map[string]string, subs map[string]string) Adoption {
	t.Helper()
	ad := Adopt(AdoptInput{Config: []byte(cfg), UCI: uci, Subscriptions: subs})
	if len(ad.Errors) > 0 {
		t.Fatalf("errors: %v", ad.Errors)
	}
	return ad
}

func dropCodes(rep map[string]any) map[string]string {
	out := map[string]string{}
	for _, d := range rep["drops"].([]any) {
		m := d.(map[string]any)
		out[m["id"].(string)] = m["severity"].(string) + ":" + m["code"].(string)
	}
	return out
}

// compileAdopted validates and compiles the adopted plan.
func compileAdopted(t *testing.T, ad Adoption) string {
	t.Helper()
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
	return string(mustCompile(t, DetectMode(dir)).text)
}

func customRules(ad Adoption) []string {
	var got []string
	for _, r := range ad.Doc["custom_rules"].([]any) {
		m := r.(map[string]any)
		got = append(got, m["type"].(string)+","+m["value"].(string)+","+m["target"].(string))
	}
	return got
}

func TestAdoptGenericACL4SSRZeroBlockers(t *testing.T) {
	ad := adoptGeneric(t, genericACL4SSR, genericUCI(), nil)
	if ad.Report["blockers"] != float64(0) {
		t.Fatalf("blockers = %v drops %v", ad.Report["blockers"], dropCodes(ad.Report))
	}
	airports := ad.Doc["airports"].([]any)
	if len(airports) != 1 || airports[0].(map[string]any)["role"] != "standard" {
		t.Fatalf("airports = %v", airports)
	}
	// community group names map onto the business targets: the catch-all
	// select group is PROXY, 直连 groups DIRECT, 拦截 groups REJECT.
	want := []string{"DOMAIN-KEYWORD,adservice,REJECT", "DOMAIN-SUFFIX,telegram.org,PROXY",
		"IP-CIDR,91.108.4.0/22,PROXY", "GEOSITE,netflix,NETFLIX", "DOMAIN-SUFFIX,example-cn.invalid,DIRECT"}
	if got := customRules(ad); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("custom rules\n got %v\nwant %v", got, want)
	}
	codes := dropCodes(ad.Report)
	for id, c := range codes {
		if strings.HasPrefix(c, "blocker:") {
			t.Fatalf("blocker %s = %s", id, c)
		}
	}
	if ad.Doc["general"].(map[string]any)["ipv6"] != false {
		t.Fatalf("IPv6 must follow the router (ipv6_enable=0): %v", ad.Doc["general"])
	}
	text := compileAdopted(t, ad)
	if !strings.Contains(text, "sub_") {
		t.Fatal("compiled config has no subscription provider")
	}
}

func TestAdoptGenericPlainProxyAutoFallback(t *testing.T) {
	ad := adoptGeneric(t, genericPlain, genericUCI(), nil)
	if ad.Report["blockers"] != float64(0) {
		t.Fatalf("blockers = %v drops %v", ad.Report["blockers"], dropCodes(ad.Report))
	}
	want := []string{"DOMAIN-SUFFIX,google.com,PROXY", "DOMAIN-KEYWORD,ads,REJECT"}
	if got := customRules(ad); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("custom rules\n got %v\nwant %v", got, want)
	}
	compileAdopted(t, ad)
}

// The stock OpenClash UCI values are not blockers: the cutover writes the
// safe values (router_self_proxy is reported as a sign-off item, never a
// dead end; enable_redirect_dns is a managed key set to 2).
func TestAdoptGenericStockUCIIsNotABlocker(t *testing.T) {
	ad := adoptGeneric(t, genericPlain, genericUCI(), nil)
	codes := dropCodes(ad.Report)
	if c := codes["router_self_proxy"]; c != "" && c != "signoff:router_self_proxy_not_0" {
		t.Fatalf("router_self_proxy drop = %q", c)
	}
	if c := codes["enable_redirect_dns"]; c != "" {
		t.Fatalf("enable_redirect_dns must not be a drop (managed key): %q", c)
	}
	so := strings.Join(toStrings(ad.Report["signoff"]), ",")
	if !strings.Contains(so, "router_self_proxy_kept") {
		t.Fatalf("signoff must name the kept router_self_proxy: %s", so)
	}
}

// Inline proxies only: the expanded subscription is recovered from the
// OpenClash subscription entry (config_subscribe address of the same
// config name); without one the preview explains the blocker instead of
// claiming no upstream.
func TestAdoptGenericInlineProxiesUseSubscriptionEntry(t *testing.T) {
	ad := adoptGeneric(t, genericInlineOnly, genericUCI(), map[string]string{"airport": "https://sub.example.invalid/inline?token=SUBCANARY"})
	if ad.Report["blockers"] != float64(0) {
		t.Fatalf("blockers = %v drops %v", ad.Report["blockers"], dropCodes(ad.Report))
	}
	airports := ad.Doc["airports"].([]any)
	if len(airports) != 1 {
		t.Fatalf("airports = %v", airports)
	}
	compileAdopted(t, ad)
	none := adoptGeneric(t, genericInlineOnly, genericUCI(), nil)
	if dropCodes(none.Report)["airports"] != "blocker:inline_proxies_no_subscription" {
		t.Fatalf("inline without subscription entry: %v", dropCodes(none.Report))
	}
}

func TestAdoptGenericReportNeverLeaks(t *testing.T) {
	for _, cfg := range []string{genericACL4SSR, genericPlain, genericInlineOnly} {
		ad := adoptGeneric(t, cfg, genericUCI(), map[string]string{"airport": "https://sub.example.invalid/inline?token=SUBCANARY"})
		b := mustJSON(t, ad.Report)
		for _, bad := range []string{"GENERIC-CANARY", "INLINE-CANARY", "SUBCANARY", "https://", "203.0.113."} {
			if strings.Contains(b, bad) {
				t.Fatalf("report leaks %q", bad)
			}
		}
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
