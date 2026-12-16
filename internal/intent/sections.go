package intent

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/accesspolicy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Cross-field rules of the schema table (post hooks) and value checks that
// need more than a type, range or closed set.

var (
	publicProtocols = map[string]bool{"ss2022": true, "anytls": true, "trojan": true, "vless-reality": true}
	certProtocols   = map[string]bool{"anytls": true, "trojan": true}
	reservedPorts   = map[int]bool{22: true, 53: true, 80: true, 443: true, 9090: true}
	ipRuleTypes     = map[any]bool{"IP-CIDR": true, "IP-CIDR6": true, "GEOIP": true}
)

func postDoc(v *validator, _ string, m, out map[string]any) {
	if x, has := m["schema_version"]; has {
		if n, ok := v.integer("schema_version", x, 1, 1<<30); ok {
			v.schema = n
			if n > SchemaVersion {
				v.add("schema_version", vault.CodeRange)
			}
		}
	}
	if x, has := m["revision"]; has {
		v.integer("revision", x, 0, 1<<30)
	}
	out["schema_version"] = SchemaVersion
	roles := map[string]bool{"direct": true}
	for _, a := range intentList(out["airports"]) {
		if x, ok := a.(map[string]any); ok {
			if role, ok := x["role"].(string); ok {
				roles[role] = true
			}
		}
	}
	roles["low_cost_only"] = roles["low_cost"]
	validatePaths(v, out, roles)
	for i, a := range intentList(out["self_pools"]) {
		if x, ok := a.(map[string]any); ok {
			if front, ok := x["front"].(string); ok && !roles[front] {
				v.add("self_pools["+strconv.Itoa(i)+"].front", vault.CodeRefMissing)
			}
		}
	}
	if arr, ok := out["airports"].([]any); ok && len(arr) > 0 {
		for _, a := range arr {
			if a.(map[string]any)["role"] == "standard" {
				return
			}
		}
		v.add("airports", vault.CodeRequired)
		return
	}
	if _, has := m["airports"]; has && out["airports"] == nil {
		return // airports itself is malformed (already reported)
	}
	for _, route := range asServiceMap(out["service_routes"]) {
		if s, ok := route.(string); ok && MediaRoute(s) {
			v.add("service_routes", vault.CodeRefMissing)
			break
		}
	}
	postSelfHosted(v, out)
}

// postSelfHosted is the B2 pure self-hosted mode (0 `airports`): Proxies is
// the default landing pool only, so the intent needs a self node and
// general.default_landing_pool (only explicit self-hosted fronts are allowed).
func postSelfHosted(v *validator, out map[string]any) {
	g, _ := out["general"].(map[string]any)
	switch {
	case len(v.sets[setNode]) == 0:
		v.add("airports", vault.CodeRequired)
	case g == nil || g["default_landing_pool"] == nil:
		v.add("general.default_landing_pool", vault.CodeRequired)
	}
}

func postAirport(v *validator, p string, _, out map[string]any) {
	if n, ok := out["priority"].(int); ok {
		if v.prio[n] {
			v.add(join(p, "priority"), vault.CodeDuplicate)
		}
		v.prio[n] = true
	}
	if s, ok := out["filter"].(string); ok && !regexOK(s) {
		v.add(join(p, "filter"), vault.CodePattern)
	}
}

func asServiceMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func intentList(x any) []any            { a, _ := x.([]any); return a }

func postMediaExit(v *validator, p string, _, out map[string]any) {
	for i, item := range intentList(out["members"]) {
		path := idx(join(p, "members"), i)
		kind, ref, _ := strings.Cut(item.(string), ":")
		switch kind {
		case "pool":
			v.member(path, ref, v.sets[setPool])
		case "sub":
			v.subscriptionMember(path, ref)
		default:
			v.add(path, vault.CodeEnum)
		}
	}
}

func postGeneral(v *validator, p string, m, out map[string]any) {
	fpm, _ := out["find_process_mode"].(string)
	v.layered = out["layered_rules"] == true
	v.findProcess = fpm != "off"
	v.minimal = out["rule_profile"] == "minimal" // v1.6.0 PR C: no stream groups
	if exits, ok := out["media_exits"].(map[string]any); ok {
		if len(exits) == 0 {
			delete(out, "media_exits")
		} else if v.minimal {
			v.add(join(p, "media_exits"), vault.CodeConflict)
		}
	}
	if out["business_rules"] == true && out["layered_rules"] != true {
		v.add(join(p, "business_rules"), vault.CodeConflict)
	}
	if raw, ok := m["disabled_rules"]; ok {
		key := join(p, "disabled_rules")
		if disabled, valid := disabledRules(raw); !valid {
			v.add(key, vault.CodeConflict)
		} else if len(disabled) > 0 {
			out["disabled_rules"] = disabled
		}
	}
	if raw, ok := m["business_parts"]; ok {
		key := join(p, "business_parts")
		parts, valid := v.object(key, raw, "downloads", "downloads_extra", "ms_cdn", "steam_cn", "apple_cdn")
		if valid {
			clean := map[string]any{}
			for id, x := range parts {
				path := join(key, id)
				if t, ok := v.str(path, x, 32); ok && v.ruleTarget(path, t) {
					clean[id] = t
				}
			}
			out["business_parts"] = clean
		}
	}
	if out["smart_lightgbm"] == true && out["smart_core"] == "off" {
		v.add(join(p, "smart_lightgbm"), vault.CodeConflict)
	}
}

// postNode: via is null for direct; {`airport`}, {`airport`, `region`},
// {`region`} (v2.1.0: cross-subscription failover) or {`role`} for relay.
func postNode(v *validator, p string, m, out map[string]any) {
	x, has := m["via"]
	if !has {
		return
	}
	p = join(p, "via")
	mode := out["mode"]
	out["via"] = nil
	switch {
	case mode == "direct":
		if x != nil {
			v.add(p, vault.CodeConflict)
		}
		return
	case x == nil:
		if mode == "relay" {
			v.add(p, vault.CodeRequired)
		}
		return
	case isFrontRef(x):
		if ref, ok := v.str(join(p, "front_group"), x.(map[string]any)["front_group"], 16); ok {
			out["via"] = map[string]any{"front_group": ref}
		}
		return
	case len(v.sets[setAirport]) == 0:
		// B2: airports are validated first; with none there is no
		// frontend for a relay node to dial through. One finding only:
		// `via.airport` is not checked against the empty subscription set too.
		v.add(p, vault.CodeConflict)
		return
	}
	vm, ok := v.object(p, x, "airport", "region", "role")
	if !ok {
		return
	}
	via := map[string]any{}
	_, hasRole := vm["role"]
	_, hasAirport := vm["airport"]
	_, hasRegion := vm["region"]
	switch {
	case hasRole && hasAirport:
		v.add(p, vault.CodeConflict)
	case hasRole:
		v.put(via, "role", join(p, "role"), vm["role"], viaRoles)
		if hasRegion {
			v.put(via, "region", join(p, "region"), vm["region"], Regions)
		}
	case hasAirport:
		if s, ok := v.member(join(p, "airport"), vm["airport"], v.sets[setAirport]); ok {
			via["airport"] = s
		}
		if hasRegion {
			v.put(via, "region", join(p, "region"), vm["region"], Regions)
		}
	case hasRegion: // v2.1.0: a region across every subscription (<R>-主备 failover)
		v.put(via, "region", join(p, "region"), vm["region"], Regions)
	default:
		v.add(p, vault.CodeRequired)
	}
	out["via"] = via
}

func (v *validator) put(dst map[string]any, key, p string, x any, set []string) {
	if s, ok := v.enum(p, x, set...); ok {
		dst[key] = s
	}
}

func postSensitive(v *validator, p string, _, out map[string]any) {
	if out["fallback"] == "PROXY" && out["fail_closed"] == true {
		v.add(join(p, "fallback"), vault.CodeConflict)
		delete(out, "fallback")
	}
}

// postRuleSet (v2.1.0): exactly one of url (public, inline) and url_ref
// (vault). An inline URL must be a plain https URL without anything
// credential-like (PublicRuleSetURL); a tokenized one belongs in the vault.
func postRuleSet(v *validator, p string, m, out map[string]any) {
	x, hasURL := m["url"]
	_, hasRef := out["url_ref"]
	switch {
	case hasURL && hasRef:
		v.add(join(p, "url"), vault.CodeConflict)
	case !hasURL && !hasRef:
		if _, raw := m["url_ref"]; !raw {
			v.add(join(p, "url"), vault.CodeRequired)
		}
	case hasURL:
		s, ok := x.(string)
		switch {
		case !ok:
			v.add(join(p, "url"), vault.CodeType)
		case !vault.ValidURL(s):
			v.add(join(p, "url"), vault.CodePattern)
		case !PublicRuleSetURL(s):
			v.add(join(p, "url"), vault.CodeSensitive)
		default:
			out["url"] = s
		}
	}
}

// privateKeys: query keys and path parts that carry a credential.
var privateKeys = [...]string{"token=", "key=", "apikey=", "api_key=", "access_token=", "auth=", "sig=", "signature=", "secret=",
	"password=", "pass=", "uuid=", "sub=", "subscribe=", "flag=", "clash=", "target=", "/api/v1/client", "/link/", "/sub/", "/subscribe/"}

// PublicRuleSetURL reports whether a rule set URL can be stored inline in
// intent.json (v2.1.0): an https URL without a query credential, path token
// or long opaque path segment. Anything else stays in the vault.
func PublicRuleSetURL(s string) bool {
	if !vault.ValidURL(s) || redact.Sensitive(strings.TrimPrefix(s, "https://")) {
		return false
	}
	l := strings.ToLower(s)
	for _, k := range privateKeys {
		if i := strings.Index(l, k); i > 0 && (k[0] == '/' || strings.ContainsRune("?&;", rune(l[i-1]))) {
			return false
		}
	}
	for _, seg := range strings.Split(strings.SplitN(s[len("https://"):], "?", 2)[0], "/") {
		if len(seg) >= 32 && strings.Trim(seg, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") == "" {
			return false
		}
	}
	return true
}
func postRule(v *validator, p string, m, out map[string]any) {
	if _, ok := out["priority"]; ok && out["late"] == true {
		v.add(join(p, "priority"), vault.CodeConflict)
	}
	if dns, ok := out["dns_target"].(string); ok {
		key := join(p, "dns_target")
		if !v.layered || (out["type"] != "DOMAIN" && out["type"] != "DOMAIN-SUFFIX") || out["target"] == "REJECT" || dns == "REJECT" || dns == "DIRECT_FIRST" || dns == "CHINA" {
			v.add(key, vault.CodeConflict)
		} else {
			v.ruleTarget(key, dns)
		}
	}
	t, tok := out["type"].(string)
	if s, ok := out["value"].(string); ok && tok && t == "RULE-SET" {
		if !v.sets[setRuleSet][s] {
			v.add(join(p, "value"), vault.CodeRefMissing)
		}
	} else if s, ok := out["value"].(string); ok && tok {
		if n, ok := ruleValue(t, s); ok {
			out["value"] = n
		} else {
			v.add(join(p, "value"), vault.CodePattern)
		}
	}
	if s, ok := out["target"].(string); ok && !v.ruleTarget(join(p, "target"), s) {
		delete(out, "target")
	}
	if _, ok := out["no_resolve"]; ok && !ipRuleTypes[out["type"]] && out["type"] != "RULE-SET" {
		v.add(join(p, "no_resolve"), vault.CodeConflict)
	}
}

func (v *validator) ruleTarget(p, s string) bool {
	switch s {
	case "DIRECT", "REJECT", "PROXY", "LOW_COST":
		return true
	}
	for _, g := range GroupTargets { // v1.6.0 PR C
		if s == g {
			if streamTargets[s] && v.minimal {
				v.add(p, vault.CodeConflict)
				return false
			}
			return true
		}
	}
	if id, ok := strings.CutPrefix(s, "exit:"); ok {
		if v.sets[setExit][id] {
			return true
		}
		v.add(p, vault.CodeRefMissing)
		return false
	}
	if id, ok := strings.CutPrefix(s, "pool:"); ok {
		if v.sets[setPool][id] {
			return true
		}
		v.add(p, vault.CodeRefMissing)
		return false
	}
	v.add(p, vault.CodeEnum)
	return false
}

func postListener(v *validator, p string, m, out map[string]any) {
	proto, _ := out["protocol"].(string)
	if out["mode"] == "public" && proto != "" && !publicProtocols[proto] {
		v.add(join(p, "protocol"), vault.CodeConflict)
	}
	if s, ok := out["listen"].(string); ok && !v.listenOK(join(p, "listen"), s, out["mode"]) {
		delete(out, "listen")
	}
	if n, ok := out["port"].(int); ok {
		switch {
		case reservedPorts[n]:
			v.add(join(p, "port"), vault.CodeRange)
		case v.ports[n]:
			v.add(join(p, "port"), vault.CodeConflict)
		}
		v.ports[n] = true
	}
	needCert := certProtocols[proto]
	if x := m["cert_ref"]; x != nil {
		if !needCert {
			v.add(join(p, "cert_ref"), vault.CodeConflict)
		} else {
			out["cert_ref"] = v.ref(join(p, "cert_ref"), x, vault.TypePEMPair, false)
		}
	} else if needCert {
		v.add(join(p, "cert_ref"), vault.CodeRequired)
	}
	v.realityFields(p, m, out, proto == "vless-reality")
}

// realityFields checks the optional Reality camouflage target: dest is
// "host:port" and every server name a public domain (no IP literal, no
// single label, no local/internal suffix; nothing is resolved here).
func (v *validator) realityFields(p string, m, out map[string]any, reality bool) {
	if x, has := m["reality_dest"]; has {
		q := join(p, "reality_dest")
		switch s, ok := v.str(q, x, 260); {
		case !reality:
			v.add(q, vault.CodeConflict)
		case !ok:
		case !realityDest(s):
			v.add(q, vault.CodePattern)
		default:
			out["reality_dest"] = strings.ToLower(s)
		}
	}
	x, has := m["reality_server_names"]
	if !has {
		return
	}
	q := join(p, "reality_server_names")
	if !reality {
		v.add(q, vault.CodeConflict)
		return
	}
	arr, ok := v.array(q, x, 1, MaxRealitySNI)
	if !ok {
		return
	}
	names := []any{}
	for i, it := range arr {
		s, ok := v.str(idx(q, i), it, 253)
		switch {
		case !ok:
		case !PublicDomain(s):
			v.add(idx(q, i), vault.CodePattern)
		default:
			names = append(names, strings.ToLower(s))
		}
	}
	if len(names) == len(arr) {
		out["reality_server_names"] = names
	}
}

func realityDest(s string) bool {
	i := strings.LastIndexByte(s, ':')
	if i <= 0 {
		return false
	}
	n, err := strconv.Atoi(s[i+1:])
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == s[i+1:] && PublicDomain(s[:i])
}

// internalSuffixes are names that never denote a public host.
var internalSuffixes = []string{".local", ".lan", ".home.arpa", ".localdomain", ".internal", ".intranet", ".home", ".corp", ".arpa", ".localhost", ".invalid", ".test"}

// PublicDomain reports a multi-label DNS name that is not an IP literal,
// localhost or an internal suffix (and whose last label is not numeric).
func PublicDomain(s string) bool {
	s = strings.ToLower(s)
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil || !vault.ValidDomain(s) || !strings.Contains(s, ".") || s == "localhost" {
		return false
	}
	for _, suf := range internalSuffixes {
		if strings.HasSuffix(s, suf) {
			return false
		}
	}
	last := s[strings.LastIndexByte(s, '.')+1:]
	_, err := strconv.Atoi(last)
	return err != nil
}

func (v *validator) listenOK(p, s string, mode any) bool {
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
		ok = s == "127.0.0.1" || s == "::1"
		for _, t := range v.nets {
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

func regexOK(s string) bool {
	_, err := regexp.Compile(s)
	return err == nil
}

func withinPrivate(p netip.Prefix) bool { return accesspolicy.Private(p) }

// cidrValue parses a CIDR (or a bare address as a host prefix) inside the
// private ranges, in canonical form; record also keeps it as a tunnel
// network for local listener checks.
func (v *validator) cidrValue(p string, x any, record bool) (any, bool) {
	s, ok := v.str(p, x, 64)
	if !ok {
		return nil, false
	}
	pf, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil {
			v.add(p, vault.CodePattern)
			return nil, false
		}
		pf = netip.PrefixFrom(a, a.BitLen())
	}
	pf = pf.Masked()
	if pf.Addr().Zone() != "" || !withinPrivate(pf) {
		v.add(p, vault.CodeRange)
		return nil, false
	}
	if record {
		v.nets = append(v.nets, pf)
	}
	return pf.String(), true
}

// domainValue: a domain or "+." suffix, lowercased.
func (v *validator) domainValue(p string, x any) (any, bool) {
	s, ok := v.str(p, x, 253)
	if !ok {
		return nil, false
	}
	s = strings.ToLower(s)
	if !vault.ValidDomain(strings.TrimPrefix(s, "+.")) {
		v.add(p, vault.CodePattern)
		return nil, false
	}
	return s, true
}

// toolValue: a read-only tool name; write/exec-like names are refused.
func (v *validator) toolValue(p string, x any) (any, bool) {
	s, ok := v.str(p, x, 64)
	if !ok {
		return nil, false
	}
	if !reToolName.MatchString(s) || reToolDeny.MatchString(s) {
		v.add(p, vault.CodePattern)
		return nil, false
	}
	return s, true
}

// ruleValue checks and normalizes a rule value for its type.
func ruleValue(t, s string) (string, bool) {
	switch t {
	case "DOMAIN", "DOMAIN-SUFFIX":
		s = strings.ToLower(s)
		return s, vault.ValidDomain(s)
	case "DOMAIN-KEYWORD":
		return s, !strings.ContainsAny(s, " ,\t") && len(s) <= 128
	case "PROCESS-NAME":
		return s, !strings.ContainsAny(s, ",/\\") && len(s) <= 128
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
