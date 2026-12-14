package compiler

import (
	"slices"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// v4 DNS section (R-1 PR-DNS): the remote DNS follows the landing group.
// The compiler derives the dns tail from the emitted rules, writes it into
// the skeleton marker and checks it with the same checker on the in-memory
// model, on the I-5 re-read and on the runtime copy. Pure string assembly:
// no URL parsing, the '#' suffix is a byte split.

// dnsPolicy is one nameserver-policy entry (document order kept).
type dnsPolicy struct {
	key  string
	vals []string
}

// dnsModel is the subset of the dns section the compiler owns. listen,
// fake-ip-filter, use-hosts and ipv6 are never read (OpenClash rewrites
// them); proxyServer is read for the compile-time check only.
type dnsModel struct {
	followDirect bool
	present      bool
	respect      string
	fallback     bool
	defaultNS    []string
	proxyServer  []string
	direct       []string
	nameserver   []string
	policy       []dnsPolicy
}

// setRules installs the checked rule list and derives the declared
// rule-sets and the dns section from it.
func (m *model) setRules(rules []taggedRule, orderedDNS bool) {
	for _, r := range rules {
		m.rules = append(m.rules, r.text)
	}
	m.ruleSets = map[string]string{}
	for _, r := range m.rules {
		if f := strings.Split(r, ","); f[0] == "RULE-SET" && len(f) >= 3 {
			if b, ok := m.customSets[f[1]]; ok { // v1.6.0 PR C
				m.ruleSets[f[1]] = b
				continue
			}
			src, _ := providerSource(f[1])
			m.ruleSets[f[1]] = src[0]
		}
	}
	if len(rules) > 0 && rules[0].seg == segSystem {
		compact := false
		for _, r := range rules {
			if r.seg == segProtect {
				compact = true
				break
			}
		}
		m.dns, m.inlineDNS = layerDNS(m, compact)
		for key := range m.inlineDNS {
			m.ruleSets[key] = "domain"
		}
	} else {
		m.dns = deriveDNS(m, orderedDNS)
	}
}

func suffixed(ups []string, group string) []string {
	out := make([]string, len(ups))
	for i, u := range ups {
		out[i] = u + "#" + group
	}
	return out
}

// deriveDNS builds the dns section: system keys, one key per landing
// target in rule order (domain rule-sets only; direct-first targets get the
// domestic DoH, R5), then the domestic key (R4), each rule-set declared in
// this compile. The default nameserver follows Proxies with no fallback.
func deriveDNS(m *model, ordered bool) dnsModel {
	d := dnsModel{present: true, respect: dnsRespectRules, defaultNS: dnsDomestic, proxyServer: dnsDomestic,
		direct: dnsDomestic, nameserver: suffixed(dnsRemote, dnsDefaultGroup)}
	for _, k := range dnsSystemKeys {
		d.policy = append(d.policy, dnsPolicy{k, []string{"system"}})
	}
	inDirect := map[string]bool{}
	for _, s := range dnsDirectSets {
		inDirect[s] = true
	}
	// With service overrides, merge adjacent targets only. Reusing an
	// earlier target could move a parent ahead of its child's DNS policy.
	var order []string
	var sets [][]string
	index := map[string]int{}
	for _, t := range ruleSetTargets(m.rules) {
		if inDirect[t[0]] && t[1] != "DIRECT" && t[0] == "bilibili_domain" {
			delete(inDirect, t[0])
		}
		if inDirect[t[0]] || m.ruleSets[t[0]] != "domain" || t[1] == "REJECT" {
			continue
		}
		i, seen := index[t[1]]
		if !seen || ordered && i != len(order)-1 {
			i = len(order)
			index[t[1]] = i
			order = append(order, t[1])
			sets = append(sets, nil)
		}
		sets[i] = append(sets[i], t[0])
	}
	for i, g := range order {
		vals := suffixed(dnsRemote, g)
		if dnsDirectFirst[g] {
			vals = dnsDomestic
		}
		d.policy = append(d.policy, dnsPolicy{"rule-set:" + strings.Join(sets[i], ","), vals})
	}
	var direct []string
	for _, s := range dnsDirectSets {
		if inDirect[s] && m.ruleSets[s] == "domain" {
			direct = append(direct, s)
		}
	}
	if len(direct) > 0 {
		d.policy = append(d.policy, dnsPolicy{"rule-set:" + strings.Join(direct, ","), dnsDomestic})
	}
	return d
}

// ruleSetTargets lists [set, target] of every RULE-SET rule in order.
func ruleSetTargets(rules []string) [][2]string {
	var out [][2]string
	for _, r := range rules {
		if f := strings.Split(r, ","); f[0] == "RULE-SET" && len(f) >= 3 {
			out = append(out, [2]string{f[1], f[2]})
		}
	}
	return out
}

// dnsBlock renders the compiler-owned dns keys at the marker indentation.
func dnsBlock(d dnsModel, ind string) string {
	var b strings.Builder
	list := func(k string, vs []string) {
		b.WriteString(ind + k + ":\n")
		for _, v := range vs {
			b.WriteString(ind + "  - " + q(v) + "\n")
		}
	}
	b.WriteString(ind + "respect-rules: " + d.respect + "\n")
	list("default-nameserver", d.defaultNS)
	list("proxy-server-nameserver", d.proxyServer)
	list("direct-nameserver", d.direct)
	b.WriteString(ind + "direct-nameserver-follow-policy: " + boolWord(d.followDirect) + "\n")
	b.WriteString(ind + "nameserver-policy:\n")
	for _, p := range d.policy {
		b.WriteString(ind + "  " + q(p.key) + ":\n")
		for _, v := range p.vals {
			b.WriteString(ind + "    - " + q(v) + "\n")
		}
	}
	list("nameserver", d.nameserver)
	return strings.TrimRight(b.String(), "\n")
}

// readDNS re-reads the owned dns subset (I-5, audit, runtime).
func readDNS(m *model, n *policy.BoundedNode) bool {
	if n == nil || n.Kind != policy.YMap {
		return false
	}
	d := dnsModel{followDirect: scalar(get(n, "direct-nameserver-follow-policy")) == "true", present: true, respect: scalar(get(n, "respect-rules")), fallback: get(n, "fallback") != nil}
	ok := true
	for _, f := range []struct {
		key string
		dst *[]string
	}{{"default-nameserver", &d.defaultNS}, {"proxy-server-nameserver", &d.proxyServer}, {"direct-nameserver", &d.direct}, {"nameserver", &d.nameserver}} {
		var lok bool
		*f.dst, lok = strList(get(n, f.key))
		ok = ok && lok
	}
	if p := get(n, "nameserver-policy"); p != nil {
		if p.Kind != policy.YMap {
			return false
		}
		for i, k := range p.Keys {
			v := p.Vals[i]
			vals, lok := strList(v)
			if v.Kind == policy.YScalar {
				vals, lok = []string{v.Value}, true
			}
			ok = ok && lok
			d.policy = append(d.policy, dnsPolicy{k, vals})
		}
	}
	m.dns = d
	return ok
}

// readRuleProviders keeps name -> behavior (I-5, audit, runtime).
func readRuleProviders(m *model, n *policy.BoundedNode) bool {
	if n == nil || n.Kind != policy.YMap {
		return false
	}
	m.ruleSets = map[string]string{}
	for i, k := range n.Keys {
		m.ruleSets[k] = scalar(get(n.Vals[i], "behavior"))
		if strings.HasPrefix(k, inlinePrefix) {
			list, ok := strList(get(n.Vals[i], "payload"))
			if !ok || len(list) == 0 || m.ruleSets[k] != "domain" || scalar(get(n.Vals[i], "type")) != "inline" {
				return false
			}
			if m.inlineDNS == nil {
				m.inlineDNS = map[string][]string{}
			}
			m.inlineDNS[k] = list
		}
	}
	return true
}

// dnsChecks are the DNS invariants shared by compile, I-5, audit and the
// runtime check.
func (c *checker) dnsChecks() {
	d := c.m.dns
	for _, g := range c.m.groups {
		if strings.ContainsAny(g.name, dnsFragBad+"\n") {
			c.add("dns_group_name", sevFail, "groups."+g.name)
		}
	}
	if !d.present {
		c.add("dns_missing", sevFail, "dns")
		return
	}
	if d.fallback {
		c.add("dns_fallback", sevFail, "dns.fallback")
	}
	if d.respect != dnsRespectRules {
		c.add("dns_respect_rules", sevFail, "dns.respect-rules")
	}
	for _, f := range []struct {
		path string
		vs   []string
	}{{"dns.default-nameserver", d.defaultNS}, {"dns.proxy-server-nameserver", d.proxyServer}, {"dns.direct-nameserver", d.direct}} {
		for _, v := range f.vs {
			if strings.Contains(v, "#") {
				c.add("dns_suffix", sevFail, f.path)
			}
		}
	}
	if len(d.nameserver) == 0 {
		c.add("dns_target", sevFail, "dns.nameserver")
	}
	for _, v := range d.nameserver {
		if t, ok := c.dnsTarget(v); !ok || t == "" || t == "DIRECT" {
			c.add("dns_target", sevFail, "dns.nameserver")
		}
	}
	targets := map[string]string{}
	for _, t := range ruleSetTargets(c.m.rules) {
		if _, seen := targets[t[0]]; !seen { // first match wins
			targets[t[0]] = t[1]
		}
	}
	if len(c.m.inlineDNS) > 0 {
		compact := false
		for k := range c.m.inlineDNS {
			if strings.HasPrefix(k, inlinePrefix+"b") {
				compact = true
				break
			}
		}
		c.m.dnsVia = c.exp.dnsVia
		expected, entries := layerDNS(c.m, compact)
		if !sameDNS(d, expected) || len(entries) != len(c.m.inlineDNS) {
			c.add("dns_binding", sevFail, "dns.nameserver-policy")
		}
		for k, want := range entries {
			if !sameList(want, c.m.inlineDNS[k]) {
				c.add("dns_binding", sevFail, "dns.nameserver-policy")
			}
		}
	}
	for _, p := range d.policy {
		for _, v := range p.vals {
			if _, ok := c.dnsTarget(v); !ok {
				c.add("dns_target", sevFail, "dns.nameserver-policy")
			}
		}
		// Mixed keys have already passed the full ordered signature and
		// payload check above, including every referenced external set.
		if len(c.m.inlineDNS) > 0 && (strings.HasPrefix(p.key, "rule-set:"+inlinePrefix) || strings.Contains(p.key, ","+inlinePrefix)) {
			continue
		}
		c.dnsPolicyEntry(p, targets)
	}
}

// dnsTarget returns the '#' suffix of an upstream ("" without one); ok is
// false when the suffix is neither DIRECT nor a generated group, or holds
// a fragment syntax character (R1).
func (c *checker) dnsTarget(v string) (string, bool) {
	i := strings.IndexByte(v, '#')
	if i < 0 {
		return "", true
	}
	t := v[i+1:]
	if strings.ContainsAny(t, dnsFragBad+"\n") {
		return t, false
	}
	_, isGroup := c.m.gidx[t]
	return t, t == "DIRECT" || isGroup
}

func (c *checker) dnsPolicyEntry(p dnsPolicy, targets map[string]string) {
	path := "dns.nameserver-policy"
	names, isSet := strings.CutPrefix(p.key, "rule-set:")
	if !isSet {
		if !strings.HasPrefix(p.key, "+.") || len(p.vals) != 1 || p.vals[0] != "system" {
			c.add("dns_ruleset", sevFail, path)
		}
		return
	}
	direct, remote := 0, map[string]bool{}
	for _, s := range strings.Split(names, ",") {
		if !c.m.domainPolicy(s) {
			c.add("dns_ruleset", sevFail, path)
			continue
		}
		switch t := targets[s]; {
		case dnsDirectFirst[t]:
			direct++
		case t == "" || t == "REJECT":
			c.add("dns_ruleset", sevFail, path)
		default:
			remote[t] = true
		}
	}
	if direct > 0 {
		// R5: a direct-first target never binds an overseas DoH.
		if len(remote) > 0 || !sameList(p.vals, dnsDomestic) {
			c.add("dns_direct_first", sevFail, path)
		}
		return
	}
	if len(remote) != 1 || len(p.vals) == 0 {
		c.add("dns_binding", sevFail, path)
		return
	}
	for t := range remote {
		for _, v := range p.vals {
			if got, _ := c.dnsTarget(v); got != t {
				c.add("dns_binding", sevFail, path)
			}
		}
	}
}

func sameList(a, b []string) bool { return slices.Equal(a, b) }

// sameDNS compares the ordered bindings directly, without constructing
// two copies of the full DNS configuration. Only fields OpenClash leaves
// alone. listen, fake-ip-filter, use-hosts, ipv6 and proxy-server-nameserver
// (OpenClash may append to it) are never compared.
func sameDNS(a, b dnsModel) bool {
	if a.followDirect != b.followDirect || a.present != b.present || a.respect != b.respect || a.fallback != b.fallback || !sameList(a.nameserver, b.nameserver) || !sameList(a.defaultNS, b.defaultNS) || !sameList(a.direct, b.direct) || len(a.policy) != len(b.policy) {
		return false
	}
	for i, p := range a.policy {
		if p.key != b.policy[i].key || !sameList(p.vals, b.policy[i].vals) {
			return false
		}
	}
	return true
}

// dnsSig keeps the historical test fingerprints stable.
func dnsSig(d dnsModel) string {
	var b strings.Builder
	b.WriteString(boolWord(d.present) + "|" + d.respect + "|" + boolWord(d.fallback) + "\n")
	for _, l := range [][]string{d.nameserver, d.defaultNS, d.direct} {
		b.WriteString(strings.Join(l, ",") + "\n")
	}
	for _, p := range d.policy {
		b.WriteString(p.key + "=" + strings.Join(p.vals, ",") + "\n")
	}
	return b.String()
}
