package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// T-B ports (part 2) of tests/test_openclash_policy.py: the four cases that
// need the Python test's own YAML/rule matchers. Those matchers are ported
// here as test-local helpers with identical semantics.

// --- matcher ports -----------------------------------------------------------

func tbDomainMatchesPattern(domain, pattern string) bool {
	dom := strings.ToLower(strings.TrimRight(domain, "."))
	pat := strings.ToLower(strings.TrimSpace(pattern))
	if strings.HasPrefix(pat, "+.") {
		sfx := pat[2:]
		return dom == sfx || strings.HasSuffix(dom, "."+sfx)
	}
	if strings.HasPrefix(pat, "*.") {
		sfx := pat[2:]
		if !strings.HasSuffix(dom, "."+sfx) {
			return false
		}
		head := dom[:len(dom)-(len(sfx)+1)]
		return !strings.Contains(head, ".")
	}
	return dom == pat
}

func tbSplitTrim(raw string) []string {
	parts := strings.Split(raw, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func tbMatchFirstRule(rules []string, network string, dstPort int, host string, rsHits map[string]bool) (string, bool) {
	h := strings.ToLower(strings.TrimRight(host, "."))
	for _, raw := range rules {
		parts := tbSplitTrim(raw)
		rtype := parts[0]
		if rtype == "AND" && strings.HasPrefix(raw, "AND,((NETWORK,UDP),(DST-PORT,443)),") {
			if strings.EqualFold(network, "UDP") && dstPort == 443 {
				return parts[len(parts)-1], true
			}
			continue
		}
		switch rtype {
		case "DOMAIN":
			if len(parts) >= 3 && h == strings.ToLower(parts[1]) {
				return parts[2], true
			}
		case "DOMAIN-SUFFIX":
			if len(parts) >= 3 {
				sfx := strings.ToLower(parts[1])
				if h == sfx || strings.HasSuffix(h, "."+sfx) {
					return parts[2], true
				}
			}
		case "DOMAIN-KEYWORD":
			if len(parts) >= 3 && strings.Contains(h, strings.ToLower(parts[1])) {
				return parts[2], true
			}
		case "RULE-SET":
			if len(parts) >= 3 && rsHits[parts[1]] {
				return parts[2], true
			}
		case "MATCH":
			if len(parts) >= 2 {
				return parts[1], true
			}
		}
	}
	return "", false
}

func tbNormServers(v any) []string {
	if arr, ok := asSlice(v); ok {
		return toStrings(arr)
	}
	if v == nil {
		return nil
	}
	return []string{sValue(v)}
}

func tbResolveNameserverPolicy(policy map[string]any, host string, rsHits map[string]bool) ([]string, bool) {
	keys := make([]string, 0, len(policy))
	for k := range policy {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !strings.HasPrefix(k, "rule-set:") && tbDomainMatchesPattern(host, k) {
			return tbNormServers(policy[k]), true
		}
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, "rule-set:") {
			continue
		}
		for _, name := range strings.Split(k[len("rule-set:"):], ",") {
			if rsHits[strings.TrimSpace(name)] {
				return tbNormServers(policy[k]), true
			}
		}
	}
	return nil, false
}

func tbCollectLeaves(groups map[string]map[string]any, start string) map[string]bool {
	visited := map[string]bool{}
	leaves := map[string]bool{}
	stack := []string{start}
	for len(stack) > 0 {
		gname := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[gname] {
			continue
		}
		visited[gname] = true
		grp := groups[gname]
		for _, target := range listToStrings(grp["proxies"]) {
			if _, isGroup := groups[target]; isGroup {
				stack = append(stack, target)
			} else {
				leaves[target] = true
			}
		}
		for _, prov := range listToStrings(grp["use"]) {
			leaves["use:"+prov] = true
		}
	}
	return leaves
}

func tbParseYAMLString(t *testing.T, text string) map[string]any {
	t.Helper()
	node, err := parseYAMLNode([]byte(text))
	if err != nil {
		t.Fatalf("parse yaml: %v", err)
	}
	doc, ok := yamlNodeValue(node).(map[string]any)
	if !ok {
		t.Fatalf("yaml root is not a mapping")
	}
	return doc
}

func tbRules(t *testing.T, doc map[string]any) []string {
	t.Helper()
	return toStrings(mustSlice(t, doc["rules"]))
}

func tbGroups(t *testing.T, doc map[string]any) map[string]map[string]any {
	t.Helper()
	arr := mustSlice(t, doc["proxy-groups"])
	out := map[string]map[string]any{}
	for _, g := range arr {
		gm, ok := asMap(g)
		if !ok {
			continue
		}
		out[sValue(gm["name"])] = gm
	}
	return out
}

func tbIndexOf(t *testing.T, list []string, item string) int {
	t.Helper()
	for i, v := range list {
		if v == item {
			return i
		}
	}
	t.Fatalf("item %q not found in %v", item, list)
	return -1
}

func tbExpectList(t *testing.T, got, want []string, label string) {
	t.Helper()
	if !equalStrings(got, want) {
		t.Fatalf("%s = %v, want %v", label, got, want)
	}
}

func tbPolicyRenderPair(t *testing.T, withBackup bool, highRisk []string) (map[string]any, map[string]any) {
	t.Helper()
	tpl := tbMainTemplate(t)
	dir := filepath.Join(t.TempDir(), "policy")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	sec := filepath.Join(dir, "secrets.yaml")
	land := filepath.Join(dir, "landing.yaml")
	cfg := filepath.Join(dir, "rendered.yaml")
	exp := filepath.Join(dir, "exported.yaml")
	rulesF := filepath.Join(dir, "high_risk_custom.yaml")
	tbPolicySecrets(t, sec, withBackup, highRisk)
	if res := cmdMergeRules(sec, nil, rulesF, false); res.Code != 0 {
		t.Fatalf("merge-rules = (%d, %q)", res.Code, res.ErrText)
	}
	if res := cmdRender(sec, tpl, land, cfg, false); res.Code != 0 {
		t.Fatalf("render = (%d, %q)", res.Code, res.ErrText)
	}
	if res := cmdExportFull(sec, tpl, exp, rulesF, false); res.Code != 0 {
		t.Fatalf("export-full = (%d, %q)", res.Code, res.ErrText)
	}
	return tbParseYAMLFile(t, cfg), tbParseYAMLFile(t, exp)
}

// 1) test_rules_order_fakeip_dns_ipv6_and_negative_controls
func TestTB_OpenclashPolicy_RulesOrderFakeIPDNSIPv6(t *testing.T) {
	docR, docE := tbPolicyRenderPair(t, false, []string{"DOMAIN,www.boc.cn", "DOMAIN-SUFFIX,risk.example.invalid"})
	expectedNS := []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}
	domesticDoH := []string{"https://dns.alidns.com/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"}
	for label, doc := range map[string]map[string]any{"rendered": docR, "exported": docE} {
		if v, ok := doc["ipv6"].(bool); !ok || v {
			t.Fatalf("%s ipv6 must be false", label)
		}
		dns, ok := asMap(doc["dns"])
		if !ok {
			t.Fatalf("%s dns missing", label)
		}
		for key, want := range map[string]bool{"ipv6": false, "prefer-h3": false, "respect-rules": true} {
			if v, ok := dns[key].(bool); !ok || v != want {
				t.Fatalf("%s dns.%s = %v, want %v", label, key, dns[key], want)
			}
		}
		if sValue(dns["listen"]) != "127.0.0.1:7874" || sValue(dns["enhanced-mode"]) != "fake-ip" || sValue(dns["fake-ip-range"]) != "198.18.0.1/16" {
			t.Fatalf("%s dns base fields = %v", label, dns)
		}
		for _, gone := range []string{"fallback", "fallback-filter"} {
			if _, found := dns[gone]; found {
				t.Fatalf("%s dns.%s must be absent", label, gone)
			}
		}
		tbExpectList(t, toStrings(mustSlice(t, dns["default-nameserver"])), expectedNS, label+" default-nameserver")
		tbExpectList(t, toStrings(mustSlice(t, dns["proxy-server-nameserver"])), expectedNS, label+" proxy-server-nameserver")
		for _, entry := range toStrings(mustSlice(t, dns["proxy-server-nameserver"])) {
			if strings.Contains(entry, "#DIRECT") {
				t.Fatalf("%s proxy-server-nameserver leaked #DIRECT", label)
			}
		}
		tbExpectList(t, toStrings(mustSlice(t, dns["nameserver"])),
			[]string{"https://8.8.8.8/dns-query#ProxyDNS", "https://1.1.1.1/dns-query#ProxyDNS"}, label+" nameserver")
		for _, key := range []string{"default-nameserver", "proxy-server-nameserver", "nameserver"} {
			for _, srv := range toStrings(mustSlice(t, dns[key])) {
				if strings.Contains(srv, "skip-cert-verify") {
					t.Fatalf("%s %s contains skip-cert-verify", label, key)
				}
			}
		}
		policy, ok := asMap(dns["nameserver-policy"])
		if !ok {
			t.Fatalf("%s nameserver-policy missing", label)
		}
		anyDirect := false
		for _, v := range policy {
			for _, entry := range tbNormServers(v) {
				if strings.Contains(entry, "#DIRECT") {
					anyDirect = true
				}
			}
		}
		if !anyDirect {
			t.Fatalf("%s nameserver-policy has no #DIRECT entry", label)
		}
		for k := range policy {
			if !strings.HasPrefix(k, "rule-set:") && strings.Contains(k, ",") {
				t.Fatalf("%s nameserver-policy key has comma: %q", label, k)
			}
		}

		rules := tbRules(t, doc)
		if rules[0] != "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT" {
			t.Fatalf("%s rules[0] = %q", label, rules[0])
		}
		for _, host := range []string{"www.boc.cn", "www.paypal.com", "example.com"} {
			if got, ok := tbMatchFirstRule(rules, "UDP", 443, host, nil); !ok || got != "REJECT" {
				t.Fatalf("%s UDP/443 %s = %q ok=%v, want REJECT", label, host, got, ok)
			}
		}
		if got, _ := tbMatchFirstRule(rules, "TCP", 443, "example.com", nil); got == "REJECT" {
			t.Fatalf("%s TCP/443 must not be REJECT", label)
		}

		fakeIP := toStrings(mustSlice(t, dns["fake-ip-filter"]))
		positive := []string{"www.boc.cn", "boc.cn", "ebsnew.boc.cn", "cn.unionpay.com", "unionpay.com",
			"www.gov.cn", "work.weixin.qq.com", "open.work.weixin.qq.com", "qyapi.weixin.qq.com"}
		for _, host := range positive {
			if got, ok := tbMatchFirstRule(rules, "TCP", 443, host, map[string]bool{"high_risk_custom": true}); !ok || got != "DIRECT" {
				t.Fatalf("%s sensitive %s = %q ok=%v, want DIRECT", label, host, got, ok)
			}
			matched := false
			for _, p := range fakeIP {
				if tbDomainMatchesPattern(host, p) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("%s %s must be Fake-IP exempt", label, host)
			}
			got, ok := tbResolveNameserverPolicy(policy, host, nil)
			if !ok || !equalStrings(got, domesticDoH) {
				t.Fatalf("%s %s policy = %v ok=%v, want %v", label, host, got, ok, domesticDoH)
			}
		}

		firstSTUN := -1
		for i, r := range rules {
			if strings.Contains(r, "🛑 STUN/WebRTC 拦截") {
				firstSTUN = i
				break
			}
		}
		if firstSTUN < 0 {
			t.Fatalf("%s STUN rules missing", label)
		}
		preSTUN := append(append([]string{}, rules[:firstSTUN]...), "MATCH,FALLTHROUGH")
		for _, neg := range []string{"notboc.cn", "myunionpay.com", "mywork.weixin.qq.com", "other.gov.cn",
			"a.www.gov.cn", "weixin.qq.com", "qq.com", "mail.qq.com"} {
			if got, ok := tbMatchFirstRule(preSTUN, "TCP", 443, neg, nil); ok && got == "DIRECT" {
				t.Fatalf("%s negative %s unexpectedly DIRECT", label, neg)
			}
		}
		if got, _ := tbMatchFirstRule(rules, "TCP", 443, "www.paypal.com", map[string]bool{"paypal_domain": true}); got != "💳 跨区支付（PayPal）" {
			t.Fatalf("%s paypal = %q", label, got)
		}
		if got, _ := tbMatchFirstRule(rules, "TCP", 443, "github.com", map[string]bool{"github_domain": true, "microsoft_domain": true}); got != "🐙 GitHub 与开发" {
			t.Fatalf("%s github = %q", label, got)
		}
		for _, host := range []string{"example.com", "openai.com"} {
			if _, ok := tbResolveNameserverPolicy(policy, host, nil); ok {
				t.Fatalf("%s %s must not resolve via policy", label, host)
			}
		}
		for _, priv := range []string{"nas.lan", "printer.local", "router.home.arpa", "1.168.192.in-addr.arpa"} {
			got, ok := tbResolveNameserverPolicy(policy, priv, nil)
			if !ok || !equalStrings(got, []string{"system"}) {
				t.Fatalf("%s private %s = %v ok=%v", label, priv, got, ok)
			}
		}
		if got, ok := tbResolveNameserverPolicy(policy, "intranet.corp.invalid", map[string]bool{"private_domain": true}); !ok || !equalStrings(got, []string{"system"}) {
			t.Fatalf("%s private rule-set = %v ok=%v", label, got, ok)
		}

		groups := tbGroups(t, doc)
		if sValue(groups["ProxyDNS"]["type"]) != "fallback" {
			t.Fatalf("%s ProxyDNS type = %v", label, groups["ProxyDNS"]["type"])
		}
		leaves := tbCollectLeaves(groups, "ProxyDNS")
		if leaves["DIRECT"] {
			t.Fatalf("%s ProxyDNS leaves contain DIRECT", label)
		}
		groups["🌐 默认代理"]["proxies"] = []any{"DIRECT"}
		if tbCollectLeaves(groups, "ProxyDNS")["DIRECT"] {
			t.Fatalf("%s ProxyDNS still reaches DIRECT after selector change", label)
		}
	}
}

// 2) test_self_host_split_sensitive_isolation_and_business_routing
func TestTB_OpenclashPolicy_SelfHostSplitIsolation(t *testing.T) {
	allowedSelf := map[string]bool{"🛡️ 自建直连": true, "🛡️ 自建中转": true, "🛡️ 自建落地容灾": true, "REJECT": true}
	sensitive := []string{"💳 跨区支付（PayPal）", "🔒 高风险定制", "🤖 AI 服务"}
	for _, withBackup := range []bool{false, true} {
		docR, docE := tbPolicyRenderPair(t, withBackup, []string{"DOMAIN-SUFFIX,risk.example.invalid"})
		groups := tbGroups(t, docR)
		directName, relayName := DeriveNodeNames(0, Node{"name": "LAX", "region": "US"})
		for grpName, role := range map[string]string{"🛡️ 自建直连": "Direct", "🛡️ 自建中转": "Relay"} {
			grp := groups[grpName]
			proxies := toStrings(mustSlice(t, grp["proxies"]))
			if sValue(grp["type"]) != "fallback" || len(proxies) == 0 || proxies[0] != "REJECT" {
				t.Fatalf("%s type/proxies = %v %v", grpName, grp["type"], proxies)
			}
			tbExpectList(t, toStrings(mustSlice(t, grp["use"])), []string{"landing_nodes"}, grpName+" use")
			if sValue(grp["filter"]) != "^([A-Z]{2}-)?Self-"+role+"-" {
				t.Fatalf("%s filter = %q", grpName, grp["filter"])
			}
		}
		relayRe := regexp.MustCompile(sValue(groups["🛡️ 自建中转"]["filter"]))
		directRe := regexp.MustCompile(sValue(groups["🛡️ 自建直连"]["filter"]))
		if !relayRe.MatchString(relayName) || relayRe.MatchString(directName) || !directRe.MatchString(directName) || directRe.MatchString(relayName) {
			t.Fatalf("role filters mismatch names %q %q", directName, relayName)
		}
		if !relayRe.MatchString("Self-Relay-Reality") || !directRe.MatchString("Self-Direct-Reality") {
			t.Fatalf("legacy names must match their own role filter")
		}
		edgeDirect, edgeRelay := DeriveNodeNames(0, Node{"name": "Edge-Relay-West", "region": "US"})
		if edgeDirect != "US-Self-Direct-Edge-Relay-West" {
			t.Fatalf("edge direct name = %q", edgeDirect)
		}
		if relayRe.MatchString(edgeDirect) || !directRe.MatchString(edgeDirect) || directRe.MatchString(edgeRelay) || !relayRe.MatchString(edgeRelay) {
			t.Fatalf("edge names leaked across roles")
		}
		tbExpectList(t, toStrings(mustSlice(t, groups["🛡️ 自建落地容灾"]["proxies"])),
			[]string{"🛡️ 自建直连", "🛡️ 自建中转"}, "landing failover proxies")
		if sValue(groups["🛡️ 自建落地容灾"]["type"]) != "fallback" {
			t.Fatalf("landing failover type = %v", groups["🛡️ 自建落地容灾"]["type"])
		}

		for _, gname := range sensitive {
			grp := groups[gname]
			if sValue(grp["type"]) != "select" {
				t.Fatalf("%s type = %v", gname, grp["type"])
			}
			if _, hasUse := grp["use"]; hasUse {
				t.Fatalf("%s must not use providers", gname)
			}
			members := toStrings(mustSlice(t, grp["proxies"]))
			if len(members) == 0 {
				t.Fatalf("%s must not be empty", gname)
			}
			for _, m := range members {
				if !allowedSelf[m] {
					t.Fatalf("%s contains non self-host member %q", gname, m)
				}
				for _, token := range []string{"香港节点", "新加坡节点", "美国节点", "日本节点", "机场", "默认代理", "DIRECT"} {
					if strings.Contains(m, token) {
						t.Fatalf("%s contains %q", gname, token)
					}
				}
			}
		}

		if toStrings(mustSlice(t, groups["国内普通业务"]["proxies"]))[0] != "DIRECT" {
			t.Fatalf("国内普通业务 must start with DIRECT")
		}
		for _, m := range toStrings(mustSlice(t, groups["稳定出口"]["proxies"])) {
			if !allowedSelf[m] {
				t.Fatalf("稳定出口 has %q", m)
			}
		}
		for _, gname := range []string{"YouTube", "Netflix"} {
			if sValue(groups[gname]["type"]) != "select" {
				t.Fatalf("%s type = %v", gname, groups[gname]["type"])
			}
			if !containsString(toStrings(mustSlice(t, groups[gname]["proxies"])), "🌐 默认代理") {
				t.Fatalf("%s missing default proxy", gname)
			}
		}
		if toStrings(mustSlice(t, groups["Netflix"]["proxies"]))[0] != "🌐 默认代理" ||
			!containsString(toStrings(mustSlice(t, groups["Netflix"]["proxies"])), "稳定出口") {
			t.Fatalf("Netflix members = %v", groups["Netflix"]["proxies"])
		}

		rules := tbRules(t, docR)
		tbExpectList(t, rules[0:6], []string{
			"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
			"DOMAIN-SUFFIX,boc.cn,DIRECT",
			"DOMAIN-SUFFIX,unionpay.com,DIRECT",
			"DOMAIN,www.gov.cn,DIRECT",
			"DOMAIN-SUFFIX,work.weixin.qq.com,DIRECT",
			"DOMAIN,qyapi.weixin.qq.com,DIRECT",
		}, "security prefix")
		tbExpectList(t, rules[6:10], []string{
			"AND,((NETWORK,UDP),(DST-PORT,3478)),🛑 STUN/WebRTC 拦截",
			"AND,((NETWORK,UDP),(DST-PORT,19302)),🛑 STUN/WebRTC 拦截",
			"DOMAIN-KEYWORD,stun,🛑 STUN/WebRTC 拦截",
			"DOMAIN-SUFFIX,stunprotocol.org,🛑 STUN/WebRTC 拦截",
		}, "stun prefix")
		if rules[10] != "RULE-SET,high_risk_custom,🔒 高风险定制" {
			t.Fatalf("rules[10] = %q", rules[10])
		}
		yt := tbIndexOf(t, rules, "RULE-SET,youtube_domain,YouTube")
		nf := tbIndexOf(t, rules, "RULE-SET,netflix_domain,Netflix")
		gg := tbIndexOf(t, rules, "RULE-SET,google_domain,🌐 默认代理")
		if yt >= gg || nf >= gg {
			t.Fatalf("YouTube/Netflix must precede Google (%d/%d/%d)", yt, nf, gg)
		}
		if !containsString(rules, "RULE-SET,cn_domain,国内普通业务") ||
			!containsString(rules, "RULE-SET,cn_ip,国内普通业务,no-resolve") ||
			containsString(rules, "RULE-SET,cn_domain,DIRECT") {
			t.Fatalf("domestic ordinary rules wrong")
		}
		if rules[len(rules)-1] != "MATCH,🐟 漏网之鱼" {
			t.Fatalf("final MATCH = %q", rules[len(rules)-1])
		}
		if sValue(groups["ProxyDNS"]["type"]) != "fallback" {
			t.Fatalf("ProxyDNS type = %v", groups["ProxyDNS"]["type"])
		}
		leaves := tbCollectLeaves(groups, "ProxyDNS")
		for _, forbidden := range []string{"DIRECT", "国内普通业务", "稳定出口"} {
			if leaves[forbidden] {
				t.Fatalf("ProxyDNS leaf %q must be unreachable", forbidden)
			}
		}

		if provs, ok := asMap(docE["proxy-providers"]); ok {
			if _, found := provs["landing_nodes"]; found {
				t.Fatalf("export must not embed landing_nodes provider")
			}
		}
		expGroups := tbGroups(t, docE)
		for _, gname := range sensitive {
			for _, m := range toStrings(mustSlice(t, expGroups[gname]["proxies"])) {
				if !allowedSelf[m] {
					t.Fatalf("export %s has %q", gname, m)
				}
			}
		}
		for _, m := range toStrings(mustSlice(t, expGroups["稳定出口"]["proxies"])) {
			if !allowedSelf[m] {
				t.Fatalf("export 稳定出口 has %q", m)
			}
		}
		tbExpectList(t, toStrings(mustSlice(t, expGroups["🛡️ 自建直连"]["proxies"])), []string{"REJECT", directName}, "export direct pool")
		tbExpectList(t, toStrings(mustSlice(t, expGroups["🛡️ 自建中转"]["proxies"])), []string{"REJECT", relayName}, "export relay pool")
		if _, hasUse := expGroups["🛡️ 自建直连"]["use"]; hasUse {
			t.Fatalf("export direct pool must not keep use")
		}
		if _, hasUse := expGroups["🛡️ 自建中转"]["use"]; hasUse {
			t.Fatalf("export relay pool must not keep use")
		}
	}
}

// 3) test_inline_landing_nodes_role_isolation_and_empty_role_fail_closed
func TestTB_OpenclashPolicy_InlineLandingRoleIsolation(t *testing.T) {
	template := "proxy-groups:\n" +
		"  - name: \"🛡️ 自建直连\"\n" +
		"    type: fallback\n" +
		"    use:\n" +
		"      - landing_nodes\n" +
		"    filter: \"^([A-Z]{2}-)?Self-Direct-\"\n" +
		"    proxies:\n" +
		"      - REJECT\n" +
		"  - name: \"🛡️ 自建中转\"\n" +
		"    type: fallback\n" +
		"    use:\n" +
		"      - landing_nodes\n" +
		"    filter: \"^([A-Z]{2}-)?Self-Relay-\"\n" +
		"    proxies:\n" +
		"      - REJECT\n" +
		"  - name: \"Other\"\n" +
		"    type: select\n" +
		"    use:\n" +
		"      - landing_nodes\n" +
		"rules:\n" +
		"  - MATCH,DIRECT\n"

	check := func(out string, direct, relay []string, label string) {
		doc := tbParseYAMLString(t, out)
		groups := tbGroups(t, doc)
		tbExpectList(t, toStrings(mustSlice(t, groups["🛡️ 自建直连"]["proxies"])), direct, label+" direct")
		tbExpectList(t, toStrings(mustSlice(t, groups["🛡️ 自建中转"]["proxies"])), relay, label+" relay")
	}
	check(inlineLandingNodesInGroups(template, []string{"US-Self-Direct-LAX"}, nil),
		[]string{"REJECT", "US-Self-Direct-LAX"}, []string{"REJECT"}, "direct-only")
	out := inlineLandingNodesInGroups(template, []string{"US-Self-Direct-LAX"}, nil)
	groups := tbGroups(t, tbParseYAMLString(t, out))
	tbExpectList(t, toStrings(mustSlice(t, groups["Other"]["proxies"])), []string{"US-Self-Direct-LAX"}, "other group")
	if _, hasUse := groups["🛡️ 自建直连"]["use"]; hasUse {
		t.Fatalf("inlined direct pool must drop use")
	}

	check(inlineLandingNodesInGroups(template, nil, []string{"US-Self-Relay-LAX"}),
		[]string{"REJECT"}, []string{"REJECT", "US-Self-Relay-LAX"}, "relay-only")
	none := inlineLandingNodesInGroups(template, nil, nil)
	groups = tbGroups(t, tbParseYAMLString(t, none))
	for _, gname := range []string{"🛡️ 自建直连", "🛡️ 自建中转"} {
		members := toStrings(mustSlice(t, groups[gname]["proxies"]))
		tbExpectList(t, members, []string{"REJECT"}, "empty "+gname)
		if containsString(members, "DIRECT") || containsString(members, "COMPATIBLE") {
			t.Fatalf("%s must never leak DIRECT/COMPATIBLE", gname)
		}
	}
}

// 4) test_private_ai_preemption_and_ad_block_ordering
func TestTB_OpenclashPolicy_PrivateAIAndAdsOrdering(t *testing.T) {
	docR, docE := tbPolicyRenderPair(t, false, []string{"DOMAIN-SUFFIX,risk.example.invalid"})
	prefix := []string{
		"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
		"DOMAIN-SUFFIX,boc.cn,DIRECT",
		"DOMAIN-SUFFIX,unionpay.com,DIRECT",
		"DOMAIN,www.gov.cn,DIRECT",
		"DOMAIN-SUFFIX,work.weixin.qq.com,DIRECT",
		"DOMAIN,qyapi.weixin.qq.com,DIRECT",
	}
	stun := []string{
		"AND,((NETWORK,UDP),(DST-PORT,3478)),🛑 STUN/WebRTC 拦截",
		"AND,((NETWORK,UDP),(DST-PORT,19302)),🛑 STUN/WebRTC 拦截",
		"DOMAIN-KEYWORD,stun,🛑 STUN/WebRTC 拦截",
		"DOMAIN-SUFFIX,stunprotocol.org,🛑 STUN/WebRTC 拦截",
	}
	privateRules := []string{
		"RULE-SET,private_domain,DIRECT",
		"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
		"IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
		"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
	}
	domesticAI := []string{
		"DOMAIN-SUFFIX,deepseek.com,DIRECT",
		"DOMAIN-SUFFIX,deepseeksvc.com,DIRECT",
		"DOMAIN-SUFFIX,doubao.com,DIRECT",
		"DOMAIN-SUFFIX,tongyi.com,DIRECT",
		"DOMAIN-SUFFIX,moonshot.cn,DIRECT",
		"DOMAIN-SUFFIX,bigmodel.cn,DIRECT",
		"DOMAIN-SUFFIX,minimaxi.com,DIRECT",
		"DOMAIN-SUFFIX,iflytek.com,DIRECT",
		"DOMAIN-SUFFIX,yiyan.baidu.com,DIRECT",
		"DOMAIN-SUFFIX,hunyuan.tencent.com,DIRECT",
		"DOMAIN,hunyuan.tencentcloudapi.com,DIRECT",
	}
	rules := tbRules(t, docR)
	tbExpectList(t, rules[0:6], prefix, "security prefix")
	tbExpectList(t, rules[6:10], stun, "stun block")
	if rules[10] != "RULE-SET,high_risk_custom,🔒 高风险定制" {
		t.Fatalf("rules[10] = %q", rules[10])
	}
	privateStart := tbIndexOf(t, rules, privateRules[0])
	if privateStart <= 10 {
		t.Fatalf("private block must follow high_risk")
	}
	tbExpectList(t, rules[privateStart:privateStart+len(privateRules)], privateRules, "private block")
	paypal := tbIndexOf(t, rules, "RULE-SET,paypal_domain,💳 跨区支付（PayPal）")
	for idx := privateStart; idx < privateStart+len(privateRules); idx++ {
		if idx >= paypal {
			t.Fatalf("private rule %d must precede paypal (%d)", idx, paypal)
		}
	}
	aiStart := tbIndexOf(t, rules, domesticAI[0])
	aiEnd := aiStart + len(domesticAI) - 1
	tbExpectList(t, rules[aiStart:aiStart+len(domesticAI)], domesticAI, "domestic AI block")
	if containsString(rules, "DOMAIN-SUFFIX,tencentcloudapi.com,DIRECT") {
		t.Fatalf("broad tencentcloudapi direct rule must not exist")
	}
	if got, _ := tbMatchFirstRule(rules, "TCP", 443, "hunyuan.tencentcloudapi.com", nil); got != "DIRECT" {
		t.Fatalf("hunyuan api = %q", got)
	}
	if got, _ := tbMatchFirstRule(rules, "TCP", 443, "cvm.na-ashburn.tencentcloudapi.com", nil); got != "🐟 漏网之鱼" {
		t.Fatalf("cvm must fall through, got %q", got)
	}
	openai := tbIndexOf(t, rules, "RULE-SET,openai_domain,🤖 AI 服务")
	anthropic := tbIndexOf(t, rules, "RULE-SET,anthropic_domain,🤖 AI 服务")
	if aiEnd >= openai || aiEnd >= anthropic {
		t.Fatalf("domestic AI must precede overseas AI rules")
	}

	rprovs, ok := asMap(docR["rule-providers"])
	if !ok {
		t.Fatalf("rule-providers missing")
	}
	ads, ok := asMap(rprovs["ads_domain"])
	if !ok {
		t.Fatalf("ads_domain provider missing")
	}
	for key, want := range map[string]string{"type": "http", "behavior": "domain", "format": "mrs", "path": "./rule_provider/ads_domain.mrs", "interval": "86400"} {
		if sValue(ads[key]) != want {
			t.Fatalf("ads_domain.%s = %v, want %s", key, ads[key], want)
		}
	}
	if !strings.HasSuffix(sValue(ads["url"]), "/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ads-all.mrs") {
		t.Fatalf("ads_domain.url = %v", ads["url"])
	}
	groups := tbGroups(t, docR)
	tbExpectList(t, toStrings(mustSlice(t, groups["🛡️ 广告拦截"]["proxies"])), []string{"REJECT", "DIRECT"}, "ads group")
	if sValue(groups["🛡️ 广告拦截"]["type"]) != "select" {
		t.Fatalf("ads group type = %v", groups["🛡️ 广告拦截"]["type"])
	}
	adsIdx := tbIndexOf(t, rules, "RULE-SET,ads_domain,🛡️ 广告拦截")
	for _, protected := range []int{paypal, openai, anthropic, aiEnd} {
		if adsIdx <= protected {
			t.Fatalf("ads rule (%d) must follow protected rule (%d)", adsIdx, protected)
		}
	}
	if adsIdx >= tbIndexOf(t, rules, "RULE-SET,github_domain,🐙 GitHub 与开发") ||
		adsIdx >= tbIndexOf(t, rules, "RULE-SET,youtube_domain,YouTube") {
		t.Fatalf("ads rule must precede business providers")
	}
	if rules[len(rules)-1] != "MATCH,🐟 漏网之鱼" {
		t.Fatalf("final MATCH = %q", rules[len(rules)-1])
	}

	expRules := tbRules(t, docE)
	expProvs, _ := asMap(docE["rule-providers"])
	if _, ok := expProvs["ads_domain"]; !ok {
		t.Fatalf("export missing ads_domain")
	}
	expGroups := tbGroups(t, docE)
	tbExpectList(t, toStrings(mustSlice(t, expGroups["🛡️ 广告拦截"]["proxies"])), []string{"REJECT", "DIRECT"}, "export ads group")
	wanted := append(append(append([]string{}, privateRules...), domesticAI...), "RULE-SET,ads_domain,🛡️ 广告拦截")
	for _, rule := range wanted {
		if !containsString(expRules, rule) {
			t.Fatalf("export missing rule %q", rule)
		}
	}
	expAds := tbIndexOf(t, expRules, "RULE-SET,ads_domain,🛡️ 广告拦截")
	for _, item := range []string{
		"RULE-SET,paypal_domain,💳 跨区支付（PayPal）",
		"RULE-SET,openai_domain,🤖 AI 服务",
		"RULE-SET,anthropic_domain,🤖 AI 服务",
	} {
		if tbIndexOf(t, expRules, item) >= expAds {
			t.Fatalf("export ads must follow %s", item)
		}
	}
	if expRules[len(expRules)-1] != "MATCH,🐟 漏网之鱼" {
		t.Fatalf("export final MATCH = %q", expRules[len(expRules)-1])
	}
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
