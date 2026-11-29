package intent

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// privateNets are the only ranges tunnels, lan_allow and local listeners may
// use.
var privateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// Inbound listener closed sets.
var (
	ListenerProtocols = []string{"ss2022", "anytls", "trojan", "vless-reality", "socks", "mixed"}
	publicProtocols   = map[string]bool{"ss2022": true, "anytls": true, "trojan": true, "vless-reality": true}
	certProtocols     = map[string]bool{"anytls": true, "trojan": true}
	reservedPorts     = map[int]bool{22: true, 53: true, 80: true, 443: true, 9090: true}
)

func regexOK(s string) bool {
	_, err := regexp.Compile(s)
	return err == nil
}

func withinPrivate(p netip.Prefix) bool {
	for _, n := range privateNets {
		if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// privateCIDR parses a CIDR (or a bare address as a host prefix) inside the
// private ranges, in canonical form.
func (v *validator) privateCIDR(p string, x any, v6 bool) (netip.Prefix, bool) {
	s, ok := v.str(p, x, 64)
	if !ok {
		return netip.Prefix{}, false
	}
	pf, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil {
			v.add(p, vault.CodePattern)
			return netip.Prefix{}, false
		}
		pf = netip.PrefixFrom(a, a.BitLen())
	}
	pf = pf.Masked()
	if pf.Addr().Zone() != "" || (v6 && !pf.Addr().Is6()) || !withinPrivate(pf) {
		v.add(p, vault.CodeRange)
		return netip.Prefix{}, false
	}
	return pf, true
}

func (v *validator) ruleList(x any, present, findProcess bool) []any {
	out := []any{}
	if !present {
		return out
	}
	arr, ok := v.array("custom_rules", x, 0, MaxRules)
	if !ok {
		return out
	}
	for i, it := range arr {
		p := idx("custom_rules", i)
		m, ok := v.object(p, it, "type", "value", "target", "no_resolve")
		if !ok {
			continue
		}
		r := map[string]any{}
		t, tok := v.req(p, m, "type", func(q string, x any) (any, bool) { return v.enum(q, x, RuleTypes...) })
		if tok {
			r["type"] = t
			if t == "PROCESS-NAME" && !findProcess {
				v.add(join(p, "type"), vault.CodeConflict)
			}
		}
		if val, ok := v.req(p, m, "value", func(q string, x any) (any, bool) { return v.str(q, x, maxRuleValue) }); ok && tok {
			if s, ok := ruleValue(t.(string), val.(string)); ok {
				r["value"] = s
			} else {
				v.add(join(p, "value"), vault.CodePattern)
			}
		}
		if tg, ok := v.req(p, m, "target", func(q string, x any) (any, bool) { return v.str(q, x, 32) }); ok {
			if v.ruleTarget(join(p, "target"), tg.(string)) {
				r["target"] = tg
			}
		}
		if x, ok := m["no_resolve"]; ok {
			if b, ok := v.boolean(join(p, "no_resolve"), x); ok {
				if t != "IP-CIDR" && t != "IP-CIDR6" && t != "GEOIP" {
					v.add(join(p, "no_resolve"), vault.CodeConflict)
				}
				r["no_resolve"] = b
			}
		}
		out = append(out, r)
	}
	return out
}

func (v *validator) ruleTarget(p, s string) bool {
	switch s {
	case "DIRECT", "REJECT", "PROXY", "LOW_COST":
		return true
	}
	if id, ok := strings.CutPrefix(s, "pool:"); ok {
		if v.pools[id] {
			return true
		}
		v.add(p, vault.CodeRefMissing)
		return false
	}
	v.add(p, vault.CodeEnum)
	return false
}

// ruleValue checks and normalizes a rule value for its type.
func ruleValue(t, s string) (string, bool) {
	switch t {
	case "DOMAIN", "DOMAIN-SUFFIX":
		s = strings.ToLower(s)
		return s, vault.ValidDomain(s)
	case "DOMAIN-KEYWORD":
		return s, !strings.ContainsAny(s, " ,\t") && len(s) <= 128
	case "IP-CIDR", "IP-CIDR6":
		pf, err := netip.ParsePrefix(s)
		if err != nil || pf.Addr().Zone() != "" || pf.Addr().Is6() != (t == "IP-CIDR6") || pf.Addr().Is4In6() {
			return "", false
		}
		return pf.Masked().String(), true
	case "GEOSITE", "GEOIP":
		return s, reGeo.MatchString(s)
	case "DST-PORT":
		return s, portSpec(s)
	case "PROCESS-NAME":
		return s, !strings.ContainsAny(s, ",/\\") && len(s) <= 128
	}
	return "", false
}

// portSpec accepts N or N-M (1..65535, N<=M).
func portSpec(s string) bool {
	lo, hi, rng := strings.Cut(s, "-")
	a, err := strconv.Atoi(lo)
	if err != nil || a < 1 || a > 65535 || strconv.Itoa(a) != lo {
		return false
	}
	if !rng {
		return true
	}
	b, err := strconv.Atoi(hi)
	return err == nil && b >= a && b <= 65535 && strconv.Itoa(b) == hi
}

func (v *validator) tunnelList(x any, present bool) ([]any, []netip.Prefix) {
	out := []any{}
	var nets []netip.Prefix
	if !present {
		return out, nets
	}
	arr, ok := v.array("tunnels", x, 0, MaxTunnels)
	if !ok {
		return out, nets
	}
	for i, it := range arr {
		p := idx("tunnels", i)
		m, ok := v.object(p, it, "id", "cidrs", "fake_ip_filter", "label")
		if !ok {
			continue
		}
		tn := map[string]any{"fake_ip_filter": []any{}}
		if id, ok := v.req(p, m, "id", func(q string, x any) (any, bool) { return v.id(q, x) }); ok {
			tn["id"] = id
		}
		cidrs := []any{}
		if raw, ok := v.req(p, m, "cidrs", func(q string, x any) (any, bool) { return v.array(q, x, 1, MaxTunnelCIDR) }); ok {
			for j, c := range raw.([]any) {
				if pf, ok := v.privateCIDR(idx(join(p, "cidrs"), j), c, false); ok {
					cidrs = append(cidrs, pf.String())
					nets = append(nets, pf)
				}
			}
		}
		tn["cidrs"] = cidrs
		if x, ok := m["fake_ip_filter"]; ok {
			tn["fake_ip_filter"] = v.domainList(join(p, "fake_ip_filter"), x, MaxFakeIP)
		}
		v.label(p, m, tn)
		out = append(out, tn)
	}
	return out, nets
}

// domainList: domains or "+." suffixes, de-duplicated, lowercased.
func (v *validator) domainList(p string, x any, max int) []any {
	out := []any{}
	arr, ok := v.array(p, x, 0, max)
	if !ok {
		return out
	}
	seen := map[string]bool{}
	for i, it := range arr {
		s, ok := v.str(idx(p, i), it, 253)
		if !ok {
			continue
		}
		s = strings.ToLower(s)
		if !vault.ValidDomain(strings.TrimPrefix(s, "+.")) {
			v.add(idx(p, i), vault.CodePattern)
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

func (v *validator) inboundSection(x any, present bool, tunnels []netip.Prefix) map[string]any {
	out := map[string]any{"enabled": false, "lan_allow": []any{}, "listeners": []any{}}
	if !present {
		return out
	}
	m, ok := v.object("inbound", x, "enabled", "lan_allow", "listeners")
	if !ok {
		return out
	}
	if b, ok := v.req("inbound", m, "enabled", func(q string, x any) (any, bool) { return v.boolean(q, x) }); ok {
		out["enabled"] = b
	}
	if raw, ok := v.req("inbound", m, "lan_allow", func(q string, x any) (any, bool) { return v.array(q, x, 0, MaxLANAllow) }); ok {
		lan := []any{}
		for i, c := range raw.([]any) {
			if pf, ok := v.privateCIDR(idx("inbound.lan_allow", i), c, false); ok {
				lan = append(lan, pf.String())
			}
		}
		out["lan_allow"] = lan
	}
	if raw, ok := v.req("inbound", m, "listeners", func(q string, x any) (any, bool) { return v.array(q, x, 0, MaxListeners) }); ok {
		ports := map[int]bool{}
		ls := []any{}
		for i, it := range raw.([]any) {
			if l := v.listener(idx("inbound.listeners", i), it, tunnels, ports); l != nil {
				ls = append(ls, l)
			}
		}
		out["listeners"] = ls
	}
	return out
}

func (v *validator) listener(p string, x any, tunnels []netip.Prefix, ports map[int]bool) map[string]any {
	m, ok := v.object(p, x, "id", "mode", "protocol", "listen", "port", "cert_ref", "route_mode", "endpoint_ref", "cred_ref")
	if !ok {
		return nil
	}
	l := map[string]any{"route_mode": "split_isolated", "endpoint_ref": nil}
	if id, ok := v.req(p, m, "id", func(q string, x any) (any, bool) { return v.id(q, x) }); ok {
		l["id"] = id
	}
	mode, _ := v.req(p, m, "mode", func(q string, x any) (any, bool) { return v.enum(q, x, "local", "public") })
	l["mode"] = mode
	proto, _ := v.req(p, m, "protocol", func(q string, x any) (any, bool) { return v.enum(q, x, ListenerProtocols...) })
	l["protocol"] = proto
	if mode == "public" && proto != nil && !publicProtocols[proto.(string)] {
		v.add(join(p, "protocol"), vault.CodeConflict)
	}
	if s, ok := v.req(p, m, "listen", func(q string, x any) (any, bool) { return v.str(q, x, 64) }); ok {
		if v.listenOK(join(p, "listen"), s.(string), mode, tunnels) {
			l["listen"] = s
		}
	}
	if n, ok := v.req(p, m, "port", func(q string, x any) (any, bool) { return v.integer(q, x, 1024, 65535) }); ok {
		switch {
		case reservedPorts[n.(int)]:
			v.add(join(p, "port"), vault.CodeRange)
		case ports[n.(int)]:
			v.add(join(p, "port"), vault.CodeConflict)
		}
		ports[n.(int)] = true
		l["port"] = n
	}
	v.listenerRefs(p, m, l, proto)
	return l
}

func (v *validator) listenOK(p, s string, mode any, tunnels []netip.Prefix) bool {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.String() != s {
		v.add(p, vault.CodePattern)
		return false
	}
	ok := false
	switch mode {
	case "public":
		ok = a.IsUnspecified()
	case "local":
		ok = a.IsLoopback() && (s == "127.0.0.1" || s == "::1")
		for _, t := range tunnels {
			ok = ok || t.Contains(a)
		}
	default:
		return false
	}
	if !ok {
		v.add(p, vault.CodeRange)
	}
	return ok
}

func (v *validator) listenerRefs(p string, m, l map[string]any, proto any) {
	needCert := proto != nil && certProtocols[proto.(string)]
	if x, ok := m["cert_ref"]; ok && x != nil {
		if !needCert {
			v.add(join(p, "cert_ref"), vault.CodeConflict)
		} else {
			l["cert_ref"] = v.ref(join(p, "cert_ref"), x, vault.TypePEMPair, false)
		}
	} else if needCert {
		v.add(join(p, "cert_ref"), vault.CodeRequired)
	}
	if x, ok := m["route_mode"]; ok {
		if s, ok := v.enum(join(p, "route_mode"), x, "split_isolated", "home_direct"); ok {
			l["route_mode"] = s
		}
	}
	if x, ok := m["endpoint_ref"]; ok {
		l["endpoint_ref"] = v.ref(join(p, "endpoint_ref"), x, vault.TypeEndpoint, true)
	}
	if x, ok := m["cred_ref"]; ok && x != nil {
		l["cred_ref"] = v.ref(join(p, "cred_ref"), x, vault.TypeInboundCred, false)
	}
}

func (v *validator) nezhaSection(x any, present bool) map[string]any {
	out := map[string]any{"enabled": false, "panel_ref": nil, "pat_ref": nil, "vps_whitelist": []any{}, "tools": []any{}}
	m := v.section("nezha", x, present, "enabled", "panel_ref", "pat_ref", "vps_whitelist", "tools")
	if x, ok := m["enabled"]; ok {
		out["enabled"], _ = v.boolean("nezha.enabled", x)
	}
	if x, ok := m["panel_ref"]; ok {
		out["panel_ref"] = v.ref("nezha.panel_ref", x, vault.TypeURL, true)
	}
	if x, ok := m["pat_ref"]; ok {
		out["pat_ref"] = v.ref("nezha.pat_ref", x, vault.TypeToken, true)
	}
	if x, ok := m["vps_whitelist"]; ok {
		out["vps_whitelist"] = v.whitelist(x)
	}
	if x, ok := m["tools"]; ok && x != nil {
		out["tools"] = v.tools(x)
	}
	return out
}

func (v *validator) whitelist(x any) []any {
	out := []any{}
	arr, ok := v.array("nezha.vps_whitelist", x, 0, MaxWhitelist)
	if !ok {
		return out
	}
	seen := map[int]bool{}
	for i, it := range arr {
		n, ok := v.integer(idx("nezha.vps_whitelist", i), it, 1, 1<<31-1)
		if !ok {
			continue
		}
		if seen[n] {
			v.add(idx("nezha.vps_whitelist", i), vault.CodeDuplicate)
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// tools: optional read-only tool names; write/exec-like names are refused.
func (v *validator) tools(x any) []any {
	out := []any{}
	arr, ok := v.array("nezha.tools", x, 0, MaxTools)
	if !ok {
		return out
	}
	seen := map[string]bool{}
	for i, it := range arr {
		p := idx("nezha.tools", i)
		s, ok := v.str(p, it, 64)
		switch {
		case !ok:
			continue
		case !reToolName.MatchString(s) || reToolDeny.MatchString(s):
			v.add(p, vault.CodePattern)
		case seen[s]:
			v.add(p, vault.CodeDuplicate)
		default:
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
