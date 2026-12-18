package compiler

import (
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// modelFromYAML rebuilds the structural model from a re-parsed config (I-5
// and audit_v4). Only names, types, member lists, dialer-proxy, provider
// filters, rules, rule-provider behaviors and the owned dns subset are
// kept: credential fields are never copied.
func modelFromYAML(root *policy.BoundedNode) (*model, bool) {
	m := newModel()
	ok := true
	for i, k := range root.Keys {
		v := root.Vals[i]
		if strings.HasPrefix(k, "include-all") || hasIncludeAll(v) && k != "proxy-groups" {
			m.topIncl = true
		}
		switch k {
		case "proxies":
			ok = ok && readProxies(m, v)
		case "proxy-providers":
			ok = ok && readProviders(m, v)
		case "proxy-groups":
			ok = ok && readGroups(m, v)
		case "rules":
			ok = ok && readRules(m, v)
		case "listeners":
			ok = ok && readListeners(m, v)
		case "sub-rules":
			ok = ok && readSubRules(m, v)
		case "rule-providers":
			ok = ok && readRuleProviders(m, v)
		case "dns":
			ok = ok && readDNS(m, v)
		}
	}
	return m, ok
}

func hasIncludeAll(n *policy.BoundedNode) bool {
	if n == nil {
		return false
	}
	for i, k := range n.Keys {
		if strings.HasPrefix(k, "include-all") || hasIncludeAll(n.Vals[i]) {
			return true
		}
	}
	for _, it := range n.Items {
		if hasIncludeAll(it) {
			return true
		}
	}
	return false
}

// The four bounded-node accessors stay out of line (v1.6.0: -12 KiB; they
// are called from hundreds of sites).
//
//go:noinline
func get(n *policy.BoundedNode, key string) *policy.BoundedNode {
	if n == nil || n.Kind != policy.YMap {
		return nil
	}
	for i, k := range n.Keys {
		if k == key {
			return n.Vals[i]
		}
	}
	return nil
}

//go:noinline
func scalar(n *policy.BoundedNode) string {
	if n == nil || n.Kind != policy.YScalar {
		return ""
	}
	return n.Value
}

//go:noinline
func strList(n *policy.BoundedNode) ([]string, bool) {
	if n == nil {
		return nil, true
	}
	if n.Kind != policy.YSeq {
		return nil, false
	}
	out := make([]string, 0, len(n.Items))
	for _, it := range n.Items {
		if it.Kind != policy.YScalar {
			return nil, false
		}
		out = append(out, it.Value)
	}
	return out, true
}

//go:noinline
func seqOrEmpty(n *policy.BoundedNode) ([]*policy.BoundedNode, bool) {
	if n == nil || (n.Kind == policy.YScalar && n.Tag == "!!null") {
		return nil, true
	}
	if n.Kind != policy.YSeq {
		return nil, false
	}
	return n.Items, true
}

func readProxies(m *model, n *policy.BoundedNode) bool {
	items, ok := seqOrEmpty(n)
	for _, it := range items {
		name := scalar(get(it, "name"))
		if name == "" {
			return false
		}
		nw := scalar(get(it, "network"))
		bypass := scalar(get(it, "skip-cert-verify")) == "true" ||
			scalar(get(it, "type")) == "vless" && (nw == "ws" || nw == "xhttp") && scalar(get(it, "tls")) != "true"
		m.addProxy(proxyNode{name: name, dialer: scalar(get(it, "dialer-proxy")), tlsBypass: bypass})
	}
	return ok
}

func readProviders(m *model, n *policy.BoundedNode) bool {
	if n != nil && n.Kind == policy.YScalar && n.Tag == "!!null" {
		return true // B2: a rewritten empty map (pure self-hosted)
	}
	if n == nil || n.Kind != policy.YMap {
		return false
	}
	for i, k := range n.Keys {
		v := n.Vals[i]
		m.providers[k] = provider{exclude: scalar(get(v, "exclude-filter")), lazy: scalar(get(get(v, "health-check"), "lazy")) == "true",
			direct: scalar(get(v, "proxy")) == "DIRECT"}
	}
	return true
}

func readGroups(m *model, n *policy.BoundedNode) bool {
	items, ok := seqOrEmpty(n)
	m.groups = make([]group, 0, min(len(items), maxGroups))
	for _, it := range items {
		g := group{name: scalar(get(it, "name")), typ: scalar(get(it, "type"))}
		var pok, uok bool
		g.proxies, pok = strList(get(it, "proxies"))
		g.use, uok = strList(get(it, "use"))
		g.includeAll = hasIncludeAll(it)
		g.emptyFallback = scalar(get(it, "empty-fallback"))
		g.filter = scalar(get(it, "filter"))
		if mediaProbeGroup(g) {
			g.probeURL = scalar(get(it, "url"))
			g.expectedStatus = scalar(get(it, "expected-status"))
			g.interval = scalar(get(it, "interval"))
		}
		if g.name == "" || !pok || !uok {
			return false
		}
		m.addGroup(g)
	}
	return ok
}

func readRules(m *model, n *policy.BoundedNode) bool {
	r, ok := strList(n)
	m.rules = r
	return ok
}
