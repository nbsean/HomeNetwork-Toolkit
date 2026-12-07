package compiler

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/inbound"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Env is the runtime input of a compile, collected by the caller during
// sync (never by a read-only report): the router addresses for the
// inbound isolation prefix and the Mihomo core version.
type Env struct {
	RouterAddrs []netip.Prefix
	// CoreChecked: a core binary is installed, so the minimum core
	// versions are enforced; Core is its version ("" when unreadable).
	CoreChecked bool
	Core        string
	// InCaps (v1.5.0 PR A Tier 0): inbound protocols the installed core
	// parsed in an in-memory -t probe, collected only when Core is
	// unreadable (Smart / alpha builds); nil = not probed.
	InCaps map[string]bool
	// CoreSmart (v1.5.0 PR A Tier 1): "yes" when `-v` names a Smart (or
	// Oix) build, "no" when it names another build, "" when unknown.
	// UCISmart: the router's OpenClash settings enable Smart (smart_enable,
	// auto_smart_switch or core_type=Smart).
	CoreSmart string
	UCISmart  bool
	// OutCaps (v2.2.0): outbound features (OutboundFeatures) the installed
	// core parsed in an in-memory -t probe, collected only when Core is
	// unreadable (Smart / alpha builds); nil = not probed.
	OutCaps map[string]bool
}

// SmartSetting is intent general.smart_core ("on" | "off" | "" = unset).
func SmartSetting(md Mode) string {
	g, _ := md.Intent.Doc["general"].(map[string]any)
	s, _ := g["smart_core"].(string)
	return s
}

// smartGate: Smart effective over a non-Smart core binary is refused. At
// start OpenClash would download a Smart core over it and, when that fails,
// set enable=0 (start_fail) - homenet never downloads or swaps binaries.
func smartGate(md Mode, env Env) []Finding {
	on := SmartSetting(md) == "on" || (SmartSetting(md) == "" && env.UCISmart)
	if !env.CoreChecked || !on || env.CoreSmart != "no" {
		return nil
	}
	return []Finding{{"smart_core_mismatch", sevFail, "core"}}
}

// ProbeProtocols are the enabled listener protocols whose inbound minimum
// core is above the base core (the ones a capability probe can vouch for),
// sorted and unique.
func ProbeProtocols(md Mode) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range inbound.Listeners(md.Intent.Doc) {
		spec, ok := intent.Protocol(l.Protocol)
		if !ok || seen[l.Protocol] || intent.CoreAtLeast(intent.BaseCore(), spec.InboundMinCore()) {
			continue
		}
		seen[l.Protocol] = true
		out = append(out, l.Protocol)
	}
	sort.Strings(out)
	return out
}

// OutboundFeatures (v2.2.0) are the self node features whose minimum core
// is above the base core: "anytls" (the protocol), "xhttp" (vless-ws-tls
// transport xhttp), "ca_sha256" (a CA pin, emitted as the TLS
// fingerprint) and "mlkem" (a vless-reality key share), sorted and unique. With an unreadable core version (Smart /
// alpha builds) each one must pass an in-memory -t probe (Env.OutCaps).
func OutboundFeatures(md Mode) []string {
	seen := map[string]bool{}
	if md.Vault != nil {
		for _, n := range asList(md.Intent.Doc["self_nodes"]) {
			c, _ := md.Vault.Cred(asStr(asMap(n)["node_ref"]))
			if spec, ok := intent.Protocol(c.Fields["protocol"]); ok && !intent.CoreAtLeast(intent.BaseCore(), spec.MinCore()) {
				seen[c.Fields["protocol"]] = true
			}
			if c.Fields["transport"] == "xhttp" {
				seen["xhttp"] = true
			}
			if c.Fields["ca_sha256"] != "" {
				seen["ca_sha256"] = true
			}
			if c.Fields["protocol"] == "vless-reality" && c.Fields["mlkem"] != "off" {
				seen["mlkem"] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// outboundProbed (v2.2.0): an unreadable core version satisfies the
// outbound requirement only when every feature that needs more than the
// base core was probed supported. A readable version is never rescued.
func outboundProbed(md Mode, env Env) bool {
	fs := OutboundFeatures(md)
	if env.Core != "" || env.OutCaps == nil || len(fs) == 0 {
		return false
	}
	for _, f := range fs {
		if !env.OutCaps[f] {
			return false
		}
	}
	return true
}

// inboundProbed: an unreadable core version satisfies the inbound
// requirement only when every protocol that needs more than the base core
// was probed supported (outbound requirements: outboundProbed).
func inboundProbed(md Mode, env Env) bool {
	ps := ProbeProtocols(md)
	if env.Core != "" || env.InCaps == nil || len(ps) == 0 {
		return false
	}
	for _, p := range ps {
		if !env.InCaps[p] {
			return false
		}
	}
	return true
}

// auditEnv lets the read-only audit compile the structure without ever
// collecting router addresses (RFC 5737 documentation address; the text
// is discarded and the core gate is not applied).
var auditEnv = Env{RouterAddrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}}

// listenerModel is the structural view of one emitted listener.
type listenerModel struct {
	name, rule string
	hasProxy   bool
}

// XHTTPMinCore gates a vless-ws-tls node with transport xhttp (v1.3 B2).
// Upstream (MetaCubeX/mihomo adapter/outbound/vless.go) has no xhttp-opts
// in v1.19.2..v1.19.21 and has it from v1.19.22; like anytls the floor is
// kept at the dual-core G2 gate's v1.19.34 on purpose. ws needs no gate
// (ws-opts exists in v1.19.2).
//
// v1.3 B3: the same floor gates a node with ca_sha256, emitted as the TLS
// `fingerprint` (MetaCubeX/mihomo component/ca, checked at v1.19.2 /
// v1.19.19 / v1.19.20 / v1.19.34). The value is compared with sha256 of the
// DER of each certificate the server presents; a match on the leaf passes
// as a plain pin; a match on a later (CA) certificate makes it the only
// trust root and the leaf is verified up to it (validity, issuance, and the
// SNI only from v1.19.20). v1.19.2 accepts any matching chain member with no
// chain or name check. A CA the server does not send (usually the root)
// never matches.
const XHTTPMinCore = "v1.19.34"

// MLKEMMinCore (v2.2.0) gates a vless-reality self node with the
// X25519MLKEM768 key share (mlkem absent or on): mihomo added
// reality-opts.support-x25519mlkem768 in v1.19.9 (MetaCubeX/mihomo 5cf0f18).
// Older cores reject the key; mlkem off keeps such a node on the base core.
const MLKEMMinCore = "v1.19.9"

// CoreRequirement is the highest minimum core the intent needs: outbound
// MinCore of every self node protocol and InboundMinCore of every enabled
// listener protocol (intent.BaseCore when nothing needs more).
func CoreRequirement(md Mode) (need, finding string) {
	need = intent.BaseCore()
	raise := func(v, code string) {
		if !intent.CoreAtLeast(need, v) {
			need, finding = v, code
		}
	}
	if md.Vault != nil {
		for _, n := range asList(md.Intent.Doc["self_nodes"]) {
			c, _ := md.Vault.Cred(asStr(asMap(n)["node_ref"]))
			if spec, ok := intent.Protocol(c.Fields["protocol"]); ok {
				raise(spec.MinCore(), "outbound_core_version")
			}
			if c.Fields["transport"] == "xhttp" || c.Fields["ca_sha256"] != "" {
				raise(XHTTPMinCore, "outbound_core_version")
			}
			if c.Fields["protocol"] == "vless-reality" && c.Fields["mlkem"] != "off" {
				raise(MLKEMMinCore, "outbound_core_version")
			}
		}
	}
	for _, l := range inbound.Listeners(md.Intent.Doc) {
		if spec, ok := intent.Protocol(l.Protocol); ok {
			raise(spec.InboundMinCore(), "inbound_core_version")
		}
	}
	return need, finding
}

// coreGate fails closed when an installed core is older than what the
// intent needs, or its version is unreadable while anything above the
// base core is needed.
//
// Registered scope (T-C V2-4, PR #5 review P2 #2): an unreadable version
// is refused only when the intent uses a protocol whose minimum core is
// above v1.19.2 (CoreRequirement returns a code); with no core installed
// (env.CoreChecked=false) nothing is checked here, the core precheck
// (mihomo -t) then runs at sync when a core exists.
func coreGate(md Mode, env Env) []Finding {
	if !env.CoreChecked {
		return nil
	}
	need, code := CoreRequirement(md)
	if code == "" || intent.CoreAtLeast(env.Core, need) {
		return nil
	}
	if code == "inbound_core_version" && inboundProbed(md, env) {
		return nil
	}
	// v2.2.0: an unreadable version passes only when the outbound features
	// were probed and, when listeners need more than the base core too,
	// the inbound protocols as well.
	if env.Core == "" && outboundProbed(md, env) && (len(ProbeProtocols(md)) == 0 || inboundProbed(md, env)) {
		return nil
	}
	return []Finding{{code, sevFail, "core"}}
}

// inboundBlock builds the listener block (nil text when there is none).
func inboundBlock(doc map[string]any, st *vault.Store, env Env, m *model) (string, []Finding) {
	ls := inbound.Listeners(doc)
	if len(ls) == 0 {
		return "", nil
	}
	b, err := inbound.Build(ls, st, env.RouterAddrs, inbound.LANAllow(doc), m.rules)
	if err != nil {
		return "", []Finding{{err.Error(), sevFail, "inbound"}}
	}
	for _, l := range ls {
		m.listeners = append(m.listeners, listenerModel{name: l.Name(), rule: l.Name()})
	}
	m.subRules = b.SubRules
	return b.Text, nil
}

// inboundChecks: every listener routes only through its own sub-rule set
// (rule: hn_in_<id>, never proxy:), every set has the isolation prefix,
// a single final MATCH and known targets, and its tail is the full main
// rule list or MATCH,DIRECT.
func (c *checker) inboundChecks() {
	for _, l := range c.m.listeners {
		p := "listeners." + l.name
		if l.hasProxy {
			c.add("inbound_proxy_key", sevFail, p)
		}
		if l.rule != l.name || !strings.HasPrefix(l.name, inbound.NamePrefix) || c.m.subRules[l.rule] == nil {
			c.add("inbound_rule", sevFail, p)
		}
	}
	for name, rules := range c.m.subRules {
		p := "sub-rules." + name
		if inbound.CheckSubRule(rules) != nil {
			c.add("inbound_isolation", sevFail, p)
			continue
		}
		for _, r := range rules {
			if !c.known(ruleTarget(r)) {
				c.add("rule_target", sevFail, p)
			}
		}
		if !tailOK(rules, c.m.rules) {
			c.add("inbound_route", sevFail, p)
		}
	}
}

// ruleTarget: policy of a main/sub-rule; an AND,((...)) payload is dropped first (only quicReject).
// AND without the AND,((...)) shape, OR, NOT: plain-rule path; 3rd field = no policy: rule_target.
func ruleTarget(r string) string {
	if i := strings.LastIndex(r, "))"); i > 0 && strings.HasPrefix(r, "AND,((") {
		r = "AND,_" + r[i+2:]
	}
	f := strings.Split(r, ",")
	if f[0] == "MATCH" && len(f) == 2 {
		return f[1]
	}
	if len(f) >= 3 {
		return f[2]
	}
	return ""
}

func tailOK(rules, main []string) bool {
	if len(rules) > 0 && rules[len(rules)-1] == "MATCH,DIRECT" {
		return true
	}
	return len(main) > 0 && len(rules) >= len(main) && strings.Join(rules[len(rules)-len(main):], "\n") == strings.Join(main, "\n")
}

// readListeners / readSubRules re-read the inbound block (I-5, audit).
func readListeners(m *model, n *policy.BoundedNode) bool {
	items, ok := seqOrEmpty(n)
	for _, it := range items {
		l := listenerModel{name: scalar(get(it, "name")), rule: scalar(get(it, "rule")), hasProxy: get(it, "proxy") != nil}
		if l.name == "" {
			return false
		}
		m.listeners = append(m.listeners, l)
	}
	return ok
}

func readSubRules(m *model, n *policy.BoundedNode) bool {
	if n == nil || n.Kind != policy.YMap {
		return false
	}
	m.subRules = map[string][]string{}
	for i, k := range n.Keys {
		r, ok := strList(n.Vals[i])
		if !ok {
			return false
		}
		m.subRules[k] = r
	}
	return true
}

func subRulesEqual(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if strings.Join(v, "\n") != strings.Join(b[k], "\n") {
			return false
		}
	}
	return true
}
