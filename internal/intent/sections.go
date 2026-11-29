package intent

import (
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Schema constants and closed sets (defined once, here).
const (
	// SchemaVersion is the intent.json schema this build reads and writes.
	SchemaVersion = 1
	MaxAirports   = 8
	MaxSelfNodes  = 32
	MaxSelfPools  = 16
	MaxPoolMember = 16
	MaxRules      = 256
	MaxTunnels    = 16
	MaxTunnelCIDR = 16
	MaxFakeIP     = 16
	MaxLANAllow   = 16
	MaxListeners  = 4
	MaxWhitelist  = 16
	MaxTools      = 16
	maxLabel      = 32
	maxFilter     = 256
	maxRuleValue  = 256
)

var topKeys = []string{"schema_version", "revision", "general", "airports", "self_nodes", "self_pools",
	"sensitive", "custom_rules", "tunnels", "personal_ref", "inbound", "nezha"}

// Regions is the closed region set (the only definition in the backend).
var Regions = []string{"HK", "TW", "JP", "SG", "US", "KR", "GB", "DE"}

// Roles is the closed subscription role set.
var Roles = []string{"standard", "low_cost", "fallback"}

// PoolStrategies is the closed pool strategy set.
var PoolStrategies = []string{"fallback", "url-test", "load-balance"}

// RuleTypes is the closed custom rule type set.
var RuleTypes = []string{"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "GEOSITE", "GEOIP", "DST-PORT", "PROCESS-NAME"}

// DefaultNezhaTools are the read-only tools assumed when nezha.tools is
// omitted or empty.
var DefaultNezhaTools = []string{"meta.whoami", "server.list", "server.get", "fs.read"}

func (v *validator) section(path string, x any, present bool, keys ...string) map[string]any {
	if !present || x == nil {
		return map[string]any{}
	}
	m, _ := v.object(path, x, keys...)
	if m == nil {
		return map[string]any{}
	}
	return m
}

func (v *validator) generalScalars(x any, present bool) map[string]any {
	m := v.section("general", x, present, "ipv6", "geodata_loader", "find_process_mode", "health_interval_s",
		"rule_profile", "default_landing_pool", "low_cost_pool")
	g := map[string]any{"ipv6": true, "geodata_loader": "memconservative", "find_process_mode": "off",
		"health_interval_s": 300, "rule_profile": "standard", "default_landing_pool": m["default_landing_pool"],
		"low_cost_pool": m["low_cost_pool"]}
	if x, ok := m["ipv6"]; ok {
		g["ipv6"], _ = v.boolean("general.ipv6", x)
	}
	enums := []struct {
		key  string
		vals []string
	}{
		{"geodata_loader", []string{"memconservative", "standard"}},
		{"find_process_mode", []string{"off", "strict", "always"}},
		{"rule_profile", []string{"standard", "no_adblock", "minimal"}},
	}
	for _, e := range enums {
		if x, ok := m[e.key]; ok {
			if s, ok := v.enum("general."+e.key, x, e.vals...); ok {
				g[e.key] = s
			}
		}
	}
	if x, ok := m["health_interval_s"]; ok {
		if n, ok := v.integer("general.health_interval_s", x, 60, 3600); ok {
			g["health_interval_s"] = n
		}
	}
	return g
}

// generalPools resolves the two pool bindings once self_pools is known.
func (v *validator) generalPools(g map[string]any) {
	for _, k := range []string{"default_landing_pool", "low_cost_pool"} {
		if g[k] == nil {
			continue
		}
		if s, ok := v.member("general."+k, g[k], v.pools); ok {
			g[k] = s
		} else {
			g[k] = nil
		}
	}
}

func (v *validator) airportList(x any, present bool) []any {
	if !present {
		v.add("airports", vault.CodeRequired)
		return []any{}
	}
	arr, ok := v.array("airports", x, 1, MaxAirports)
	out := []any{}
	if !ok {
		return out
	}
	prio := map[int]bool{}
	standard := false
	for i, it := range arr {
		p := idx("airports", i)
		m, ok := v.object(p, it, "id", "role", "priority", "subscription_ref", "filter", "health_interval_s", "label")
		if !ok {
			continue
		}
		a := map[string]any{}
		if id, ok := v.req(p, m, "id", func(q string, x any) (any, bool) { return v.id(q, x) }); ok {
			a["id"] = id
			v.airports[id.(string)] = true
		}
		if r, ok := v.req(p, m, "role", func(q string, x any) (any, bool) { return v.enum(q, x, Roles...) }); ok {
			a["role"] = r
			standard = standard || r == "standard"
		}
		if n, ok := v.req(p, m, "priority", func(q string, x any) (any, bool) { return v.integer(q, x, 1, 8) }); ok {
			if prio[n.(int)] {
				v.add(join(p, "priority"), vault.CodeDuplicate)
			}
			prio[n.(int)] = true
			a["priority"] = n
		}
		if x, ok := m["subscription_ref"]; ok {
			a["subscription_ref"] = v.ref(join(p, "subscription_ref"), x, vault.TypeURL, false)
		} else {
			v.add(join(p, "subscription_ref"), vault.CodeRequired)
		}
		v.airportOptional(p, m, a)
		out = append(out, a)
	}
	if len(arr) > 0 && !standard {
		v.add("airports", vault.CodeRequired)
	}
	return out
}

func (v *validator) airportOptional(p string, m, a map[string]any) {
	if x, ok := m["filter"]; ok {
		if s, ok := v.str(join(p, "filter"), x, maxFilter); ok {
			if !regexOK(s) {
				v.add(join(p, "filter"), vault.CodePattern)
			}
			a["filter"] = s
		}
	}
	if x, ok := m["health_interval_s"]; ok {
		if n, ok := v.integer(join(p, "health_interval_s"), x, 60, 3600); ok {
			a["health_interval_s"] = n
		}
	}
	v.label(p, m, a)
}

func (v *validator) label(p string, m, a map[string]any) {
	if x, ok := m["label"]; ok {
		if s, ok := v.str(join(p, "label"), x, maxLabel); ok {
			a["label"] = s
		}
	}
}

// req applies check to a required key, reporting "required" when absent.
func (v *validator) req(p string, m map[string]any, key string, check func(string, any) (any, bool)) (any, bool) {
	x, ok := m[key]
	if !ok {
		v.add(join(p, key), vault.CodeRequired)
		return nil, false
	}
	return check(join(p, key), x)
}

func (v *validator) nodeList(x any, present bool) []any {
	out := []any{}
	if !present {
		return out
	}
	arr, ok := v.array("self_nodes", x, 0, MaxSelfNodes)
	if !ok {
		return out
	}
	for i, it := range arr {
		p := idx("self_nodes", i)
		m, ok := v.object(p, it, "id", "region", "node_ref", "mode", "via", "label")
		if !ok {
			continue
		}
		n := map[string]any{}
		if id, ok := v.req(p, m, "id", func(q string, x any) (any, bool) { return v.id(q, x) }); ok {
			n["id"] = id
			v.nodes[id.(string)] = true
		}
		if r, ok := v.req(p, m, "region", func(q string, x any) (any, bool) { return v.enum(q, x, Regions...) }); ok {
			n["region"] = r
		}
		if x, ok := m["node_ref"]; ok {
			n["node_ref"] = v.ref(join(p, "node_ref"), x, vault.TypeNode, false)
		} else {
			v.add(join(p, "node_ref"), vault.CodeRequired)
		}
		mode, _ := v.req(p, m, "mode", func(q string, x any) (any, bool) { return v.enum(q, x, "direct", "relay") })
		n["mode"] = mode
		via, has := m["via"]
		if !has {
			v.add(join(p, "via"), vault.CodeRequired)
		} else {
			n["via"] = v.via(join(p, "via"), via, mode)
		}
		v.label(p, m, n)
		out = append(out, n)
	}
	return out
}

// via: null for direct; {airport}, {airport, region} or {role} for relay.
func (v *validator) via(p string, x any, mode any) any {
	if mode == "direct" {
		if x != nil {
			v.add(p, vault.CodeConflict)
		}
		return nil
	}
	if x == nil {
		if mode == "relay" {
			v.add(p, vault.CodeRequired)
		}
		return nil
	}
	m, ok := v.object(p, x, "airport", "region", "role")
	if !ok {
		return nil
	}
	out := map[string]any{}
	_, hasRole := m["role"]
	_, hasAirport := m["airport"]
	_, hasRegion := m["region"]
	switch {
	case hasRole && (hasAirport || hasRegion):
		v.add(p, vault.CodeConflict)
	case hasRole:
		if s, ok := v.enum(join(p, "role"), m["role"], "standard", "low_cost"); ok {
			out["role"] = s
		}
	case hasAirport:
		if s, ok := v.member(join(p, "airport"), m["airport"], v.airports); ok {
			out["airport"] = s
		}
		if hasRegion {
			if s, ok := v.enum(join(p, "region"), m["region"], Regions...); ok {
				out["region"] = s
			}
		}
	default:
		v.add(p, vault.CodeRequired)
	}
	return out
}

func (v *validator) poolList(x any, present bool) []any {
	out := []any{}
	if !present {
		return out
	}
	arr, ok := v.array("self_pools", x, 0, MaxSelfPools)
	if !ok {
		return out
	}
	for i, it := range arr {
		p := idx("self_pools", i)
		m, ok := v.object(p, it, "id", "members", "strategy", "label")
		if !ok {
			continue
		}
		pl := map[string]any{"strategy": "fallback"}
		if id, ok := v.req(p, m, "id", func(q string, x any) (any, bool) { return v.id(q, x) }); ok {
			pl["id"] = id
			v.pools[id.(string)] = true
		}
		if x, ok := m["members"]; ok {
			pl["members"] = v.idRefs(join(p, "members"), x, 1, MaxPoolMember, v.nodes)
		} else {
			v.add(join(p, "members"), vault.CodeRequired)
		}
		if x, ok := m["strategy"]; ok {
			if s, ok := v.enum(join(p, "strategy"), x, PoolStrategies...); ok {
				pl["strategy"] = s
			}
		}
		v.label(p, m, pl)
		out = append(out, pl)
	}
	return out
}

// idRefs validates a de-duplicated list of references into set.
func (v *validator) idRefs(p string, x any, lo, hi int, set map[string]bool) []any {
	out := []any{}
	arr, ok := v.array(p, x, lo, hi)
	if !ok {
		return out
	}
	seen := map[string]bool{}
	for i, it := range arr {
		s, ok := v.member(idx(p, i), it, set)
		if !ok {
			continue
		}
		if seen[s] {
			v.add(idx(p, i), vault.CodeDuplicate)
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func (v *validator) sensitiveSection(x any, present bool) map[string]any {
	m := v.section("sensitive", x, present, "ai", "hq_ip")
	out := map[string]any{}
	for _, k := range []string{"ai", "hq_ip"} {
		out[k] = v.sensitiveGroup("sensitive."+k, m[k])
	}
	return out
}

// sensitiveGroup: {pools, fail_closed, fallback?}; DIRECT is never allowed.
func (v *validator) sensitiveGroup(p string, x any) map[string]any {
	g := map[string]any{"pools": []any{}, "fail_closed": true}
	if x == nil {
		return g
	}
	m, ok := v.object(p, x, "pools", "fail_closed", "fallback")
	if !ok {
		return g
	}
	if x, ok := m["pools"]; ok {
		g["pools"] = v.idRefs(join(p, "pools"), x, 0, MaxSelfPools, v.pools)
	}
	if x, ok := m["fail_closed"]; ok {
		if b, ok := v.boolean(join(p, "fail_closed"), x); ok {
			g["fail_closed"] = b
		}
	}
	if x, ok := m["fallback"]; ok {
		s, ok := v.enum(join(p, "fallback"), x, "REJECT", "PROXY")
		if ok && s == "PROXY" && g["fail_closed"] == true {
			v.add(join(p, "fallback"), vault.CodeConflict)
		} else if ok {
			g["fallback"] = s
		}
	}
	return g
}
