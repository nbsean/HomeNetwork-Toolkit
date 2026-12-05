// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v1.6.0 PR V: self-hosted providers (vmess nodes behind a dialer-proxy
// override) are adopted as v4 relay nodes + landing pools instead of being
// a blocker; AI / HQ stay pinned to the self-hosted landing.

const (
	shIP1   = "203.0.113.71"
	shIP2   = "203.0.113.72"
	shIP3   = "203.0.113.73"
	shPath  = "/canary-path"
)

// synthetic uuids built at run time (no uuid literal in the source)
var shUUID1, shUUID2, shUUID3 = synthUUID("1"), synthUUID("6"), synthUUID("b")

func synthUUID(c string) string {
	r := func(n int) string { return strings.Repeat(c, n) }
	return strings.Join([]string{r(8), r(4), "4" + r(3), "8" + r(3), r(12)}, "-")
}

const shConfig = `mode: rule
proxy-providers:
  FLOWER:
    type: http
    url: "https://canary-sub.invalid/flower"
  PRPR:
    type: http
    url: "https://canary-sub.invalid/prpr"
  SELF-HOST-HK-NODE-PROVIDER:
    type: http
    url: "https://canary-sub.invalid/self"
    path: ./proxy_provider/self-hk.yaml
    filter: "(?i)港|hk"
    override:
      additional-prefix: "[HK] "
      dialer-proxy: 前置-上游
  SELF-HOST-US-NODE-PROVIDER:
    type: http
    url: "https://canary-sub.invalid/self"
    path: ./proxy_provider/self-us.yaml
    filter: "(?i)美|us"
    override:
      dialer-proxy: 前置-上游
  LOW-COST-SELF-HOST-HK-NODE-PROVIDER:
    type: http
    url: "https://canary-sub.invalid/self2"
    path: ./proxy_provider/self-low.yaml
    filter: "(?i)港|hk"
    override:
      dialer-proxy: 前置-上游-成本优先
proxy-groups:
  - name: Proxies
    type: select
    proxies: [南部落地代理, 东部落地代理, 全局FALLBACK]
  - name: AI专用
    type: select
    proxies: [美国-自建, 香港-自建, 全局FALLBACK]
  - name: 高质量IP专用
    type: select
    proxies: [美国-自建, 香港-自建, 全局FALLBACK]
  - name: 成本优化
    type: fallback
    proxies: [香港-自建-成本优先, Proxies]
  - name: 南部落地代理
    type: fallback
    proxies: [香港-自建, 全局FALLBACK]
  - name: 东部落地代理
    type: fallback
    proxies: [美国-自建, 全局FALLBACK]
  - name: 香港-自建
    type: fallback
    use: [SELF-HOST-HK-NODE-PROVIDER]
  - name: 美国-自建
    type: select
    use: [SELF-HOST-US-NODE-PROVIDER]
  - name: 香港-自建-成本优先
    type: fallback
    use: [LOW-COST-SELF-HOST-HK-NODE-PROVIDER]
  - name: 前置-上游
    type: select
    proxies: [HK-FLOWER-NODE]
  - name: 前置-上游-成本优先
    type: select
    proxies: [HK-PRPR-NODE, 前置-上游]
  - name: 全局FALLBACK
    type: fallback
    proxies: [HK-FLOWER-NODE, HK-PRPR-NODE]
  - name: HK-FLOWER-NODE
    type: url-test
    use: [FLOWER]
    filter: "(?i)港"
  - name: HK-PRPR-NODE
    type: url-test
    use: [PRPR]
    filter: "(?i)港"
  - name: NO-MATCH
    type: select
    proxies: [Proxies, DIRECT]
rules:
  - DOMAIN-SUFFIX,ai.example,AI专用
  - MATCH,NO-MATCH
`

func shNode(name, ip, uuid string) string {
	return "  - {name: \"" + name + "\", type: vmess, server: " + ip + ", port: 18080, uuid: " + uuid +
		", alterId: 0, cipher: auto, udp: true, tls: false, network: http, dialer-proxy: x, http-opts: {method: GET, path: [\"" + shPath + "\"]}}\n"
}

func shInput() AdoptInput {
	all := "proxies:\n" + shNode("香港 01", shIP1, shUUID1) + shNode("美国 01", shIP2, shUUID2) + shNode("美国 02", shIP3, shUUID3)
	return AdoptInput{Config: []byte(shConfig), UCI: map[string]string{"router_self_proxy": "0", "enable_redirect_dns": "2"},
		ProviderFiles: map[string][]byte{
			"SELF-HOST-HK-NODE-PROVIDER":          []byte(all),
			"SELF-HOST-US-NODE-PROVIDER":          []byte(all),
			"LOW-COST-SELF-HOST-HK-NODE-PROVIDER": []byte("proxies:\n" + shNode("香港 01", shIP1, shUUID1) + shNode("美国 01", shIP2, shUUID2)),
		}}
}

func TestAdoptSelfHostedProvidersBecomeLandingPools(t *testing.T) {
	ad := Adopt(shInput())
	if ad.Report["blockers"] != float64(0) {
		t.Fatalf("blockers: %v", ad.Report["drops"])
	}
	// 3 distinct vault nodes (the HK node is shared by the standard and the low-cost provider)
	nodes := 0
	for _, c := range ad.Creds {
		if c.Cred.Type == vault.TypeNode {
			nodes++
			if c.Cred.Fields["protocol"] != "vmess" || c.Cred.Fields["network"] != "http" || c.Cred.Fields["path"] != shPath {
				t.Fatalf("node fields: %v", c.Cred.Fields["network"])
			}
		}
	}
	if nodes != 3 {
		t.Fatalf("vault nodes = %d, want 3", nodes)
	}
	sn := ad.Doc["self_nodes"].([]any)
	var desc []string
	for _, n := range sn {
		m := n.(map[string]any)
		desc = append(desc, m["region"].(string)+"/"+m["via"].(map[string]any)["role"].(string))
	}
	if strings.Join(desc, ",") != "HK/standard,US/standard,US/standard,HK/low_cost" {
		t.Fatalf("self_nodes = %v", desc)
	}
	g := ad.Doc["general"].(map[string]any)
	if g["default_landing_pool"] != "land" || g["low_cost_pool"] != "land_low" {
		t.Fatalf("general = %v", g)
	}
	// pools keep the source preference: Proxies = HK first, AI / HQ = US first
	var pools []string
	for _, x := range ad.Doc["self_pools"].([]any) {
		m := x.(map[string]any)
		var ms []string
		for _, id := range m["members"].([]any) {
			ms = append(ms, id.(string))
		}
		pools = append(pools, m["id"].(string)+"="+strings.Join(ms, ","))
	}
	if strings.Join(pools, " ") != "land=hk_1,us_1,us_2 land_low=hk_1_low land_ai=us_1,us_2,hk_1" {
		t.Fatalf("pools = %v", pools)
	}
	sens := ad.Doc["sensitive"].(map[string]any)
	for _, k := range []string{"ai", "hq_ip"} {
		s := sens[k].(map[string]any)
		if p, _ := s["pools"].([]any); len(p) != 1 || p[0] != "land_ai" {
			t.Fatalf("%s pools = %v", k, s["pools"])
		}
	}
	for _, c := range ad.Report["signoff"].([]any) {
		if c == "sensitive_not_isolated" {
			t.Fatal("AI / HQ are pinned: no sensitive_not_isolated sign-off")
		}
	}
	b, _ := json.Marshal(ad.Report)
	for _, bad := range []string{shUUID1, shUUID2, shUUID3, shIP1, shIP2, shIP3, shPath, "canary-sub"} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("report leaks %q", bad)
		}
	}
	// the adopted plan validates and compiles, AI pinned to the landing pool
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
	vault.Save(dir, st)
	intent.Save(dir, res.Doc, 1)
	text := string(mustCompile(t, DetectMode(dir)).text)
	for _, w := range []string{"type: vmess", "dialer-proxy: \"💰 低成本前置\"", "- name: \"🤖 AI专用\"\n    type: fallback\n    proxies:\n      - \"" + poolGroupPrefix + "land_ai\""} {
		if !strings.Contains(text, w) {
			t.Fatalf("compiled text missing %q", w)
		}
	}
}

func TestAdoptSelfHostedMissingCacheStaysBlocker(t *testing.T) {
	in := shInput()
	delete(in.ProviderFiles, "SELF-HOST-US-NODE-PROVIDER")
	ad := Adopt(in)
	found := false
	for _, d := range ad.Report["drops"].([]any) {
		m := d.(map[string]any)
		found = found || (m["id"] == "provider:SELF-HOST-US-NODE-PROVIDER" && m["code"] == "self_hosted_cache_missing" && m["severity"] == DropBlocker)
	}
	if !found {
		t.Fatalf("missing cache must block: %v", ad.Report["drops"])
	}
}
