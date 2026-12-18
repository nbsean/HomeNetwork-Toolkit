// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v1.6.0 PR V: a self-hosted provider (proxy-provider with an
// override.dialer-proxy) is adopted as v4 relay nodes instead of being a
// blocker. Its nodes come from the provider's cached file on the router
// (AdoptInput.ProviderFiles), selected by the provider filter and
// de-duplicated by server|port|uuid across providers: one vault node per
// distinct node, one self_node per (node, front role). The dialer-proxy
// group decides the role: a front whose name marks cost (成本 / low / cost)
// is low_cost, anything else standard. Pools: land = standard relays,
// land_low = low-cost relays; Proxies / 成本优化 / AI / HQ are pinned to them.

type adSelfNode struct {
	ID     string `json:"id"`
	Region string `json:"region"`
	Ref    string `json:"node_ref"`
	Mode   string `json:"mode"`
	Via    struct {
		Role string `json:"role"`
	} `json:"via"`
	Label string `json:"label,omitempty"`
}

type adPool struct {
	ID       string   `json:"id"`
	Members  []string `json:"members"`
	Strategy string   `json:"strategy"`
}

// shState collects the adopted self-hosted nodes across providers.
type shState struct {
	refs     map[string]string // identity -> vault ref
	nodes    []adSelfNode
	seen     map[string]bool   // identity|role
	n        map[string]int    // region -> count
	from     map[string]string // standard self_node id -> provider name
	sensPool string            // the pool AI / HQ are pinned to
}

var reCost = regexp.MustCompile(`(?i)成本|low|cost`)

// selfHosted adopts one self-hosted provider; false = blocker (reported).
func (a *adoptCtx) selfHosted(name string, p *policy.BoundedNode, row *adSub) bool {
	if a.sh == nil {
		a.sh = &shState{refs: map[string]string{}, seen: map[string]bool{}, n: map[string]int{}, from: map[string]string{}}
	}
	b, ok := a.in.ProviderFiles[name]
	root, err := policy.ParseBoundedYAML(b, policy.MaxRuntimePolicyBytes, 0)
	items, _ := seqOrEmpty(get(root, "proxies"))
	if !ok || err != nil || len(items) == 0 {
		row.Reason = "self_hosted_cache_missing"
		return false
	}
	role := "standard"
	if reCost.MatchString(scalar(get(get(p, "override"), "dialer-proxy"))) || reCost.MatchString(name) {
		role = "low_cost"
	}
	f := scalar(get(p, "filter"))
	var rx *regexp.Regexp
	if f != "" {
		if rx, err = regexp.Compile(f); err != nil {
			row.Reason = "self_hosted_unsupported"
			return false
		}
	}
	added := 0
	for _, it := range items {
		nm := scalar(get(it, "name"))
		if rx != nil && !rx.MatchString(nm) {
			continue
		}
		fields, ok := vmessFields(it)
		if !ok {
			row.Reason = "self_hosted_unsupported"
			return false
		}
		region := regionOf(nm)
		if region == "" {
			region = regionOf(name)
		}
		if region == "" {
			row.Reason = "self_hosted_unsupported"
			return false
		}
		h := sha256.Sum256([]byte(fields["server"] + "|" + fields["port"] + "|" + fields["uuid"]))
		key := hex.EncodeToString(h[:6])
		ref, have := a.sh.refs[key]
		if !have {
			a.sh.n[region]++
			ref = "sh_" + strings.ToLower(region) + "_" + strconv.Itoa(a.sh.n[region])
			a.sh.refs[key] = ref
			a.creds = append(a.creds, intent.NewCred{Ref: ref, Cred: vault.Cred{Type: vault.TypeNode, Fields: fields}})
		}
		if a.sh.seen[key+"|"+role] {
			continue
		}
		a.sh.seen[key+"|"+role] = true
		sn := adSelfNode{ID: strings.TrimPrefix(ref, "sh_"), Region: region, Ref: ref, Mode: "relay", Label: truncLabel(region + " 自建")}
		if role == "low_cost" {
			sn.ID += "_low"
		}
		sn.Via.Role = role
		if role == "standard" {
			a.sh.from[sn.ID] = name
		}
		a.sh.nodes = append(a.sh.nodes, sn)
		added++
	}
	if added == 0 && !a.anySeen(items, rx) {
		row.Reason = "self_hosted_cache_missing"
		return false
	}
	row.Status, row.Role, row.Priority = "carry", role, added
	return true
}

func (a *adoptCtx) anySeen(items []*policy.BoundedNode, rx *regexp.Regexp) bool {
	for _, it := range items {
		if rx == nil || rx.MatchString(scalar(get(it, "name"))) {
			return true
		}
	}
	return false
}

// vmessFields maps one cached Mihomo vmess proxy to the vault field set;
// anything outside it (alterId != 0, grpc / h2, skip-cert-verify, reality)
// is unsupported.
func vmessFields(it *policy.BoundedNode) (map[string]string, bool) {
	if scalar(get(it, "type")) != "vmess" || atoiOr(scalar(get(it, "alterId")), 0) != 0 || scalar(get(it, "skip-cert-verify")) == "true" {
		return nil, false
	}
	f := map[string]string{"protocol": "vmess", "server": scalar(get(it, "server")), "port": scalar(get(it, "port")),
		"uuid": scalar(get(it, "uuid")), "network": scalar(get(it, "network"))}
	if f["network"] == "" {
		f["network"] = "tcp"
	}
	if c := scalar(get(it, "cipher")); c != "" && c != "auto" {
		f["cipher"] = c
	}
	if scalar(get(it, "tls")) == "true" {
		f["tls"] = "true"
		if s := scalar(get(it, "servername")); s != "" {
			f["sni"] = s
		}
	}
	switch f["network"] {
	case "http":
		o := get(it, "http-opts")
		ps, _ := strList(get(o, "path"))
		if len(ps) != 1 || (scalar(get(o, "method")) != "" && scalar(get(o, "method")) != "GET") {
			return nil, false
		}
		f["path"] = ps[0]
		if hs, _ := strList(get(get(o, "headers"), "Host")); len(hs) == 1 {
			f["host"] = hs[0]
		}
	case "ws":
		o := get(it, "ws-opts")
		f["path"] = scalar(get(o, "path"))
		if h := scalar(get(get(o, "headers"), "Host")); h != "" {
			f["host"] = h
		}
	case "tcp":
	default:
		return nil, false
	}
	if _, errs := vault.Validate(vault.TypeNode, nil, f); len(errs) > 0 {
		return nil, false
	}
	return f, true
}

// SelfHostedProviderPaths (v1.6.0 PR V) lists, by provider name, the
// cached file path of every self-hosted provider of the source config, as
// the running copy names it (relative "./x" paths are under the OpenClash
// directory; the caller joins and reads them). Names / paths only.
func SelfHostedProviderPaths(source, running []byte) map[string]string {
	return ProviderPaths(source, running, true)
}

// ProviderPaths lists the cached file path of every proxy provider of the
// source config (only the self-hosted ones when selfOnly), as the running
// copy names it. Names / paths only.
func ProviderPaths(source, running []byte, selfOnly bool) map[string]string {
	out := map[string]string{}
	src, err1 := policy.ParseBoundedYAML(source, policy.MaxRuntimePolicyBytes, 0)
	run, err2 := policy.ParseBoundedYAML(running, policy.MaxRuntimePolicyBytes, 0)
	if err1 != nil || err2 != nil {
		return out
	}
	pp, rp := get(src, "proxy-providers"), get(run, "proxy-providers")
	if pp == nil || pp.Kind != policy.YMap {
		return out
	}
	for _, n := range pp.Keys {
		if selfOnly && scalar(get(get(get(pp, n), "override"), "dialer-proxy")) == "" {
			continue
		}
		if !selfOnly && (scalar(get(get(pp, n), "url")) == "" ||
			scalar(get(get(pp, n), "url")) != scalar(get(get(rp, n), "url"))) {
			continue // a same-named provider in an older running copy
		}
		path := scalar(get(get(rp, n), "path"))
		if path == "" {
			path = scalar(get(get(pp, n), "path"))
		}
		if path != "" {
			out[n] = path
		}
	}
	return out
}

// selfBlocked: a self-hosted provider stayed a blocker.
func (a *adoptCtx) selfBlocked() bool {
	for _, d := range a.rep.Drops {
		if d.Kind == "self_hosted_provider" {
			return true
		}
	}
	return false
}

// providerOrder: the self-hosted providers in the order a group reaches
// them (depth first over its members), e.g. AI专用 = [美国-自建, 香港-自建].
func (a *adoptCtx) providerOrder(group string) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(n string)
	walk = func(n string) {
		g := a.groups[n]
		if g == nil || seen[n] {
			return
		}
		seen[n] = true
		use, _ := strList(get(g, "use"))
		for _, u := range use {
			if a.selfPPs[u] && !seen["p:"+u] {
				seen["p:"+u] = true
				out = append(out, u)
			}
		}
		px, _ := strList(get(g, "proxies"))
		for _, p := range px {
			walk(p)
		}
	}
	walk(group)
	return out
}

// orderedMembers sorts the standard self nodes by the provider order of a
// source group (stable; nodes of unreached providers keep their place last).
func (a *adoptCtx) orderedMembers(members []string, group string) []string {
	rank := map[string]int{}
	for i, p := range a.providerOrder(group) {
		rank[p] = i + 1
	}
	out := append([]string{}, members...)
	key := func(id string) int {
		if r := rank[a.sh.from[id]]; r > 0 {
			return r
		}
		return 99
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && key(out[j]) < key(out[j-1]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// selfHostedDoc completes the adopted doc with nodes, pools and the pinned
// defaults; ok=false when nothing self-hosted was adopted. The landing pool
// keeps the preference order of the source Proxies group; AI / HQ get their
// own pool when their source group prefers another order.
func (a *adoptCtx) selfHostedDoc(d *adDoc) bool {
	if a.sh == nil || len(a.sh.nodes) == 0 {
		return false
	}
	land, low := adPool{ID: "land", Strategy: "fallback"}, adPool{ID: "land_low", Strategy: "fallback"}
	for _, n := range a.sh.nodes {
		if n.Via.Role == "low_cost" {
			low.Members = append(low.Members, n.ID)
		} else {
			land.Members = append(land.Members, n.ID)
		}
	}
	if len(land.Members) == 0 {
		land, low = low, adPool{}
		land.ID = "land"
	}
	sensPool := "land"
	if len(a.sh.from) > 0 {
		land.Members = a.orderedMembers(land.Members, gProxies)
		ai := a.orderedMembers(land.Members, "AI专用")
		if strings.Join(ai, ",") != strings.Join(land.Members, ",") {
			sensPool = "land_ai"
			defer func() { d.Pools = append(d.Pools, adPool{ID: "land_ai", Members: ai, Strategy: "fallback"}) }()
		}
	}
	d.Nodes = a.sh.nodes
	d.Pools = []adPool{land}
	d.General.Landing = "land"
	if len(low.Members) > 0 {
		d.Pools = append(d.Pools, low)
		d.General.LowCost = "land_low"
	}
	a.sh.sensPool = sensPool
	return true
}
