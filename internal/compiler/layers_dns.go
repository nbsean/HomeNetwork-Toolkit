// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import "strings"

const inlinePrefix = "hn-dns-"

// Use ordered domain providers throughout. Mixing a domain trie with provider
// policies can let a more specific suffix outrank an earlier service choice.
// Inline entries need neither a download nor a persistent provider cache.
func layerDNS(m *model) (dnsModel, map[string][]string) {
	d := dnsModel{present: true, respect: dnsRespectRules, defaultNS: dnsDomestic, proxyServer: dnsDomestic, direct: dnsDomestic, nameserver: suffixed(dnsRemote, dnsDefaultGroup)}
	for _, k := range dnsSystemKeys {
		d.policy = append(d.policy, dnsPolicy{k, []string{"system"}})
	}
	payloads := map[string][]string{}
	seen := map[string]bool{}
	last, group := "", ""
	for i, r := range m.rules {
		f := strings.Split(r, ",")
		if len(f) < 3 || f[2] == "REJECT" {
			continue
		}
		key := f[1]
		switch f[0] {
		case "RULE-SET":
			if m.ruleSets[key] != "domain" || seen[key] {
				continue
			}
			seen[key] = true
			group = ""
			if last == f[2] && len(d.policy) > 0 && !strings.HasPrefix(d.policy[len(d.policy)-1].key, "rule-set:"+inlinePrefix) {
				d.policy[len(d.policy)-1].key += "," + key
				continue
			}
		case "DOMAIN", "DOMAIN-SUFFIX":
			if f[0] == "DOMAIN-SUFFIX" {
				key = "+." + key
			}
			if group != "" && last == f[2] {
				payloads[group] = append(payloads[group], key)
				continue
			}
			group = inlinePrefix + itoa(i)
			payloads[group] = []string{key}
			key = group
		default:
			continue
		}
		last = f[2]
		vals := dnsDomestic
		if !dnsDirectFirst[last] {
			vals = suffixed(dnsRemote, last)
		}
		d.policy = append(d.policy, dnsPolicy{"rule-set:" + key, vals})
	}
	return d, payloads
}
