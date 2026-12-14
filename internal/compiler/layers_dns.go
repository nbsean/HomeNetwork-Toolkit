// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import "strings"

const inlinePrefix = "hn-dns-"

// DNS overrides come from validated intent only, never from a resolver URL
// or the generated YAML. Keep the first occurrence in routing priority order.
func customDNS(doc map[string]any) map[string]string {
	var via map[string]string
	rules := asList(doc["custom_rules"])
	for _, x := range rules {
		r := asMap(x)
		if r["disabled"] != true && r["dns_target"] != nil {
			via = map[string]string{}
			break
		}
	}
	if via == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, tier := range []uint8{segCustom, segNormal, segExtra} {
		for _, x := range rules {
			r := asMap(x)
			if r["disabled"] == true || customTier(r, true) != tier {
				continue
			}
			line := customRule(r)
			if !seen[line] && r["dns_target"] != nil {
				via[line] = resolveRuleTarget(asStr(r["dns_target"]))
			}
			seen[line] = true
		}
	}
	return via
}

// Use ordered domain providers throughout. Mixing a domain trie with provider
// policies can let a more specific suffix outrank an earlier service choice.
// Inline entries need neither a download nor a persistent provider cache.
func layerDNS(m *model, compact bool) (dnsModel, map[string][]string) {
	d := dnsModel{present: true, respect: dnsRespectRules, defaultNS: dnsDomestic, proxyServer: dnsDomestic, direct: dnsDomestic, nameserver: suffixed(dnsRemote, dnsDefaultGroup)}
	for _, k := range dnsSystemKeys {
		d.policy = append(d.policy, dnsPolicy{k, []string{"system"}})
	}
	payloads := map[string][]string{}
	seen := map[string]bool{}
	last, group := "", ""
	// A DNS run may contain both MRS and inline providers. Fold only
	// adjacent equal resolvers, never across a different policy.
	prefix := inlinePrefix
	var literals map[string]bool
	if compact {
		prefix += "b"
		literals = map[string]bool{}
	}

	for i, r := range m.rules {
		f := strings.Split(r, ",")
		if len(f) < 3 || f[2] == "REJECT" {
			continue
		}
		key, target := f[1], f[2]
		if via := m.dnsVia[r]; via != "" {
			if dnsDirectFirst[target] && !dnsDirectFirst[via] {
				d.followDirect = true
			}
			target = via
		}
		if compact && dnsDirectFirst[target] {
			target = "DIRECT"
		}
		if compact && last != target && (f[0] == "DOMAIN" || f[0] == "DOMAIN-SUFFIX") {
			group = ""
		}
		switch f[0] {
		case "RULE-SET":
			if !m.domainPolicy(key) || seen[key] {
				continue
			}
			seen[key] = true
			if !compact || last != target {
				group = ""
			}
			if !compact && last == target && len(d.policy) > 0 && !strings.HasPrefix(d.policy[len(d.policy)-1].key, "rule-set:"+inlinePrefix) {
				d.policy[len(d.policy)-1].key += "," + key
				continue
			}
		case "DOMAIN", "DOMAIN-SUFFIX":
			if f[0] == "DOMAIN-SUFFIX" {
				key = "+." + key
			}
			if compact {
				if literals[key] {
					continue
				}
				literals[key] = true
			}
			if group != "" && last == target {
				payloads[group] = append(payloads[group], key)
				continue
			}
			group = prefix + itoa(i)
			payloads[group] = []string{key}
			key = group
		default:
			continue
		}
		if compact && last == target {
			d.policy[len(d.policy)-1].key += "," + key
			continue
		}
		last = target
		vals := dnsDomestic
		if !dnsDirectFirst[last] {
			vals = suffixed(dnsRemote, last)
		}
		d.policy = append(d.policy, dnsPolicy{"rule-set:" + key, vals})
	}
	return d, payloads
}
