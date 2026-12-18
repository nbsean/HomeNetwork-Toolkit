package intent

import (
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
	"strings"
)

// The intent schema is a static table interpreted by one generic walker
// (validator.obj / validator.value). Each object lists its fields in
// processing order; cross-field rules live in the schema's post function.

// Schema constants and closed sets (defined once, here).
const (
	// SchemaVersion is the intent.json schema this build reads and writes.
	SchemaVersion = 1
	MaxAirports   = 8
	MaxSelfNodes  = 32
	MaxSelfPools  = 16
	MaxPoolMember = 16
	MaxRules      = 256
	MaxRuleSets   = 64 // v1.6.0 PR C; v2.1.0: 32 -> 64
	MaxTunnels    = 16
	MaxTunnelCIDR = 16
	MaxFakeIP     = 16
	MaxLANAllow   = 16
	MaxListeners  = 4
	MaxWhitelist  = 16
	MaxTools      = 16
	MaxRealitySNI = 4
	maxLabel      = 32
	maxFilter     = 256
	maxRuleValue  = 256
)

// Regions is the closed region set (the only definition in the backend).
var Regions = []string{"HK", "TW", "JP", "SG", "US", "KR", "GB", "DE"}

// Roles is the closed subscription role set.
var Roles = []string{"standard", "low_cost", "fallback"}

// SmartCoreValues is the closed general.smart_core set (v1.5.0 PR A).
var SmartCoreValues = []string{"on", "off"}

// PoolStrategies is the closed pool strategy set.
var PoolStrategies = []string{"fallback", "url-test", "load-balance"}

// RuleTypes is the closed custom rule type set (v1.6.0 PR C: + RULE-SET,
// appended; the value names a rule_sets id).
var RuleTypes = []string{"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "GEOSITE", "GEOIP", "DST-PORT", "PROCESS-NAME", "RULE-SET"}

// GroupTargets are the business-group custom rule targets (v1.6.0 PR C,
// appended to the rule_targets enum after pool:<id>).
var GroupTargets = []string{"DIRECT_FIRST", "CHINA", "AI", "HQ_IP", "STREAM", "NETFLIX", "YOUTUBE"}

// streamTargets are the targets whose groups the minimal rule profile omits.
var streamTargets = map[string]bool{"STREAM": true, "NETFLIX": true, "YOUTUBE": true}

// RuleSetBehaviors / RuleSetFormats are the closed rule_sets[] value sets.
var RuleSetBehaviors = []string{"domain", "ipcidr", "classical"}
var RuleSetFormats = []string{"text", "yaml", "mrs"}

// ListenerProtocols is the closed inbound listener protocol set.
var ListenerProtocols = []string{"ss2022", "anytls", "trojan", "vless-reality", "socks", "mixed"}

// DefaultNezhaTools are the read-only tools assumed when nezha.tools is
// omitted or empty.
var DefaultNezhaTools = []string{"meta.whoami", "server.list", "server.get", "fs.read"}

var (
	geodataLoaders  = []string{"memconservative", "standard"}
	findProcModes   = []string{"off", "strict", "always"}
	ruleProfiles    = []string{"standard", "no_adblock", "minimal"}
	nodeModes       = []string{"direct", "relay"}
	listenerModes   = []string{"local", "public"}
	routeModes      = []string{"split_isolated", "home_direct"}
	viaRoles        = []string{"standard", "low_cost"}
	sensitiveFallbk = []string{"REJECT", "PROXY"}
)

// kind is the value kind of one schema field.
type kind uint8

const (
	kStr    kind = iota + 1 // string, max a bytes
	kID                     // ID, registered in set a (0: none)
	kEnum                   // one of enum
	kInt                    // integer a..b
	kBool                   // boolean
	kRef                    // credential reference of type refTypes[a]
	kMember                 // name of an entry in set a
	kCIDR                   // private CIDR; a=1 also records a tunnel network
	kDomain                 // domain or "+." suffix, lowercased
	kTool                   // read-only nezha tool name
	kList                   // array a..b of item
	kObj                    // object of sub
	kSkip                   // allowed key handled by the post function
	kRSID                   // rule set id (^[a-z][a-z0-9_]{0,31}$), unique among rule sets, set a
)

// Reference sets for kID / kMember.
const (
	setNone = iota
	setAirport
	setNode
	setPool
	setRuleSet // v1.6.0 PR C
	setFront
	setExit
	setCount
)

// Only reference fields need a vault type. Index the closed set with
// the same descriptor slot used by kID for its set, rather than carrying
// a string in every field. Index zero is not a credential type.
const (
	refURL = iota + 1
	refNode
	refEndpoint
	refInboundCred
	refToken
	refDomainList
)

var refTypes = [...]string{
	refURL: vault.TypeURL, refNode: vault.TypeNode,
	refEndpoint: vault.TypeEndpoint, refInboundCred: vault.TypeInboundCred,
	refToken: vault.TypeToken, refDomainList: vault.TypeDomainList,
}

// field flags.
const (
	fReq     = 1 << iota // required
	fNull                // JSON null accepted as a value (stored as null)
	fNilDef              // absent stores null
	fNullAbs             // JSON null treated as absent
	fUniq                // list items must be unique
	fDefObj              // absent object stores its defaults
	fOmitAbs             // v1.6.0: absent list stays absent (no stored [])
)

type field struct {
	key   string
	k     kind
	flags uint8
	// Static bounds only. Keep input values full-width through validation.
	a    uint16    // length, minimum, set or reference index
	b    int32     // maximum, up to 2^31-1
	enum *[]string // only kEnum needs a slice header
	def  any
	item *field
	sub  *schema
}

type schema struct {
	fields []field
	post   func(v *validator, p string, m, out map[string]any)
}

func (f *field) has(fl uint8) bool { return f.flags&fl != 0 }

var labelField = field{key: "label", k: kStr, a: maxLabel}

// Literal list descriptors keep the item constraints in static data.
var airportSchema = schema{fields: []field{
	{key: "id", k: kID, flags: fReq, a: setAirport},
	{key: "role", k: kEnum, flags: fReq, enum: &Roles},
	{key: "priority", k: kInt, flags: fReq, a: 1, b: MaxAirports},
	{key: "subscription_ref", k: kRef, flags: fReq, a: refURL},
	{key: "filter", k: kStr, a: maxFilter},
	{key: "health_interval_s", k: kInt, a: 60, b: 3600},
	labelField,
}, post: postAirport}

var nodeSchema = schema{fields: []field{
	{key: "id", k: kID, flags: fReq, a: setNode},
	{key: "region", k: kEnum, flags: fReq, enum: &Regions},
	{key: "node_ref", k: kRef, flags: fReq, a: refNode},
	{key: "mode", k: kEnum, flags: fReq, enum: &nodeModes},
	{key: "via", k: kSkip, flags: fReq},
	labelField,
}, post: postNode}

var viaSchema = schema{fields: []field{
	{key: "front_group", k: kSkip}, {key: "airport", k: kSkip}, {key: "region", k: kSkip}, {key: "role", k: kSkip},
}}

var poolSchema = schema{fields: []field{
	{key: "front_group", k: kMember, a: setFront}, {key: "auto", k: kObj, sub: &autoSchema},
	{key: "front", k: kEnum, enum: &[]string{"standard", "low_cost", "low_cost_only", "direct"}},
	{key: "id", k: kID, flags: fReq, a: setPool},
	{key: "members", k: kList, flags: fReq | fUniq, b: MaxPoolMember, item: &field{k: kMember, a: setNode}},
	{key: "strategy", k: kEnum, enum: &PoolStrategies, def: "fallback"},
	labelField,
}}

// A missing policy keeps the original Mihomo selector. Explicit policies
// must choose their failure behaviour; never infer permission to fall back.
var mediaExit = schema{fields: []field{
	{key: "members", k: kList, flags: fReq | fUniq, a: 1, b: 16, item: &field{k: kStr, a: 32}},
	{key: "fail_closed", k: kBool, flags: fReq},
	{key: "service_probe", k: kBool},
}, post: postMediaExit}

var mediaExits = schema{fields: []field{
	{key: "youtube", k: kObj, sub: &mediaExit},
	{key: "netflix", k: kObj, sub: &mediaExit},
	{key: "stream", k: kObj, sub: &mediaExit},
}}

var generalSchema = schema{fields: []field{
	{key: "media_exits", k: kObj, sub: &mediaExits},
	{key: "ipv6", k: kBool, def: true},
	{key: "geodata_loader", k: kEnum, enum: &geodataLoaders, def: "memconservative"},
	{key: "find_process_mode", k: kEnum, enum: &findProcModes, def: "off"},
	{key: "health_interval_s", k: kInt, a: 60, b: 3600, def: 300},
	{key: "layered_rules", k: kBool},
	{key: "business_rules", k: kBool},
	{key: "sukka_reject", k: kBool},
	{key: "business_parts", k: kSkip},
	{key: "disabled_rules", k: kSkip},
	{key: "rule_profile", k: kEnum, enum: &ruleProfiles, def: "standard"},
	{key: "default_landing_pool", k: kMember, flags: fNull | fNilDef, a: setPool},
	{key: "low_cost_pool", k: kMember, flags: fNull | fNilDef, a: setPool},
	// B4 (Contract v2): optional, no stored default (absent = "standard"),
	// so existing intents and their normalised form stay byte-identical.
	{key: "network_preset", k: kEnum, enum: &[]string{"standard", "weak"}},
	// v1.5.0 PR A Tier 1: optional unified Smart toggle; absent = keep the
	// router's OpenClash settings (no stored default, byte-identical).
	{key: "smart_core", k: kEnum, enum: &SmartCoreValues},
	// v2.0.0: optional LightGBM weight prediction on Smart groups (absent =
	// false, no stored default). Refused with smart_core "off".
	{key: "smart_lightgbm", k: kBool},
}, post: postGeneral}

var sensitiveGroupSchema = schema{fields: []field{
	{key: "pools", k: kList, flags: fUniq, b: MaxSelfPools, item: &field{k: kMember, a: setPool}},
	{key: "fast_recovery", k: kBool},
	{key: "fail_closed", k: kBool, def: true},
	{key: "fallback", k: kEnum, enum: &sensitiveFallbk},
}, post: postSensitive}

var sensitiveSchema = schema{fields: []field{
	{key: "ai", k: kObj, flags: fNullAbs | fDefObj, sub: &sensitiveGroupSchema},
	{key: "hq_ip", k: kObj, flags: fNullAbs | fDefObj, sub: &sensitiveGroupSchema},
}}

// ruleSetSchema (v1.6.0 PR C): a custom rule provider. v2.1.0: a public URL
// is stored inline (url); a private / tokenized one lives in the vault
// (url_ref). Exactly one of the two (postRuleSet).
var ruleSetSchema = schema{fields: []field{
	{key: "id", k: kRSID, flags: fReq, a: setRuleSet},
	{key: "behavior", k: kEnum, flags: fReq, enum: &RuleSetBehaviors},
	{key: "format", k: kEnum, flags: fReq, enum: &RuleSetFormats},
	{key: "url", k: kSkip},
	{key: "url_ref", k: kRef, a: refURL},
	{key: "interval_s", k: kInt, a: 3600, b: 604800},
	labelField,
}, post: postRuleSet}

// Names from MetaCubeX/meta-rules-dat, meta/geo/geosite. Only catalog entries
// may become provider names, cache filenames and download paths.
func KnownService(name string) bool {
	catalogOnce.Do(loadCatalog)
	return name != "" && !strings.ContainsAny(name, "\r\n") &&
		(strings.HasPrefix(serviceNames, name+"\n") || strings.Contains(serviceNames, "\n"+name+"\n"))
}

var serviceSchema = schema{}

func (v *validator) serviceRoutes(p string, x any) map[string]any {
	m, ok := x.(map[string]any)
	if !ok {
		v.add(p, vault.CodeType)
		return nil
	}
	out := map[string]any{}
	for key, value := range m {
		if !KnownService(key) {
			v.add(join(p, safeKey(key)), vault.CodeUnknownKey)
			continue
		}
		path := join(p, key)
		target, ok := v.value(path, &field{k: kStr, a: 64}, value)
		if ok && (MediaRoute(target.(string)) && !v.minimal || v.ruleTarget(path, target.(string))) {
			out[key] = target
		}
	}
	return out
}

var ruleSchema = schema{fields: []field{
	{key: "type", k: kEnum, flags: fReq, enum: &RuleTypes},
	{key: "value", k: kStr, flags: fReq, a: maxRuleValue},
	{key: "target", k: kStr, flags: fReq, a: 32},
	{key: "no_resolve", k: kBool},
	{key: "dns_target", k: kStr, a: 32},
	// v2.1.0: a disabled rule keeps its place in the list and is not emitted
	// (absent = enabled, no stored default).
	{key: "disabled", k: kBool},
	// v2.1.0: late rules are emitted after the built-in LAN / domestic tiers
	// (C3-C6), in the adblock slot C8, keeping their relative list order.
	{key: "late", k: kBool},
	{key: "priority", k: kEnum, enum: &[]string{"force", "normal", "extra"}},
}, post: postRule}

var tunnelSchema = schema{fields: []field{
	{key: "id", k: kID, flags: fReq},
	{key: "cidrs", k: kList, flags: fReq, a: 1, b: MaxTunnelCIDR, item: &field{k: kCIDR, a: 1}},
	{key: "fake_ip_filter", k: kList, flags: fUniq, b: MaxFakeIP, item: &field{k: kDomain}},
	labelField,
}}

var listenerSchema = schema{fields: []field{
	{key: "id", k: kID, flags: fReq},
	{key: "mode", k: kEnum, flags: fReq, enum: &listenerModes},
	{key: "protocol", k: kEnum, flags: fReq, enum: &ListenerProtocols},
	{key: "listen", k: kStr, flags: fReq, a: 64},
	{key: "port", k: kInt, flags: fReq, a: 1024, b: 65535},
	{key: "cert_ref", k: kSkip},
	{key: "route_mode", k: kEnum, enum: &routeModes, def: "split_isolated"},
	{key: "endpoint_ref", k: kRef, flags: fNull | fNilDef, a: refEndpoint},
	{key: "cred_ref", k: kRef, flags: fNullAbs, a: refInboundCred},
	// T-C V2-3: Reality camouflage target (vless-reality only; defaults
	// live in the inbound package table).
	{key: "reality_dest", k: kSkip},
	{key: "reality_server_names", k: kSkip},
}, post: postListener}

var inboundSchema = schema{fields: []field{
	{key: "enabled", k: kBool, flags: fReq, def: false},
	{key: "lan_allow", k: kList, flags: fReq, b: MaxLANAllow, item: &field{k: kCIDR}},
	{key: "listeners", k: kList, flags: fReq, b: MaxListeners, item: &field{k: kObj, sub: &listenerSchema}},
}}

var nezhaSchema = schema{fields: []field{
	{key: "enabled", k: kBool, def: false},
	{key: "panel_ref", k: kRef, flags: fNull | fNilDef, a: refURL},
	{key: "pat_ref", k: kRef, flags: fNull | fNilDef, a: refToken},
	{key: "vps_whitelist", k: kList, flags: fUniq, b: MaxWhitelist, item: &field{k: kInt, a: 1, b: 1<<31 - 1}},
	{key: "tools", k: kList, flags: fUniq | fNullAbs, b: MaxTools, item: &field{k: kTool}},
}}

// docSchema: field order is the processing order (sets are filled before
// they are referenced: subscriptions, nodes, pools, then everything else).
var docSchema = schema{fields: []field{
	{key: "schema_version", k: kSkip},
	{key: "revision", k: kSkip},
	// B2: 0 upstream subscriptions (`airports`) is the pure self-hosted mode (rules in postDoc).
	{key: "airports", k: kList, b: MaxAirports, item: &field{k: kObj, sub: &airportSchema}},
	{key: "self_nodes", k: kList, b: MaxSelfNodes, item: &field{k: kObj, sub: &nodeSchema}},
	{key: "front_groups", k: kList, flags: fOmitAbs, b: 8, item: &field{k: kObj, sub: &frontSchema}},
	{key: "self_pools", k: kList, b: MaxSelfPools, item: &field{k: kObj, sub: &poolSchema}},
	{key: "exit_groups", k: kList, flags: fOmitAbs, b: 8, item: &field{k: kObj, sub: &exitSchema}},
	{key: "general", k: kObj, flags: fNullAbs | fDefObj, sub: &generalSchema},
	{key: "sensitive", k: kObj, flags: fNullAbs | fDefObj, sub: &sensitiveSchema},
	// v1.6.0 PR C: before custom_rules (RULE-SET values reference it); absent
	// stays absent so existing documents keep their bytes.
	{key: "rule_sets", k: kList, flags: fOmitAbs, a: 0, b: MaxRuleSets, item: &field{k: kObj, sub: &ruleSetSchema}},
	{key: "service_routes", k: kObj, sub: &serviceSchema},
	{key: "custom_rules", k: kList, b: MaxRules, item: &field{k: kObj, sub: &ruleSchema}},
	{key: "tunnels", k: kList, b: MaxTunnels, item: &field{k: kObj, sub: &tunnelSchema}},
	{key: "personal_ref", k: kRef, flags: fNull | fNilDef, a: refDomainList},
	{key: "inbound", k: kObj, flags: fDefObj, sub: &inboundSchema},
	{key: "nezha", k: kObj, flags: fNullAbs | fDefObj, sub: &nezhaSchema},
}, post: postDoc}

func (s *schema) keys() []string {
	out := make([]string, len(s.fields))
	for i := range s.fields {
		out[i] = s.fields[i].key
	}
	return out
}

// defaults is the stored form of an absent object.
func (s *schema) defaults() map[string]any {
	out := map[string]any{}
	for i := range s.fields {
		s.fields[i].setDefault(out)
	}
	return out
}

// obj validates one object against s; nil when x is not an object.
func (v *validator) obj(p string, x any, s *schema) map[string]any {
	if s == &serviceSchema {
		return v.serviceRoutes(p, x)
	}
	m, ok := v.object(p, x, s.keys()...)
	if !ok {
		return nil
	}
	out := map[string]any{}
	for i := range s.fields {
		f := &s.fields[i]
		q := join(p, f.key)
		raw, has := m[f.key]
		if has && raw == nil && f.has(fNullAbs) {
			has = false
		}
		if !has {
			if f.has(fReq) {
				v.add(q, vault.CodeRequired)
			}
			f.setDefault(out)
			continue
		}
		if f.k == kSkip {
			continue
		}
		if val, ok := v.value(q, f, raw); ok {
			out[f.key] = val
		}
	}
	if s.post != nil {
		s.post(v, p, m, out)
	}
	return out
}

func (f *field) setDefault(out map[string]any) {
	switch {
	case f.def != nil:
		out[f.key] = f.def
	case f.k == kList && !f.has(fOmitAbs):
		out[f.key] = []any{}
	case f.has(fNilDef):
		out[f.key] = nil
	case f.k == kObj && f.has(fDefObj):
		out[f.key] = f.sub.defaults()
	}
}

// value validates one field value; ok=false means a finding was recorded.
func (v *validator) value(p string, f *field, x any) (any, bool) {
	if x == nil && f.has(fNull) {
		return nil, true
	}
	switch f.k {
	case kStr:
		return v.str(p, x, int(f.a))
	case kID:
		s, ok := v.id(p, x)
		if ok && f.a != setNone {
			v.sets[f.a][s] = true
		}
		return s, ok
	case kRSID:
		s, ok := v.ruleSetID(p, x)
		if ok {
			v.sets[f.a][s] = true
		}
		return s, ok
	case kEnum:
		return v.enum(p, x, (*f.enum)...)
	case kInt:
		return v.integer(p, x, int(f.a), int(f.b))
	case kBool:
		return v.boolean(p, x)
	case kRef:
		r := v.ref(p, x, refTypes[f.a], false)
		return r, r != nil
	case kMember:
		return v.member(p, x, v.sets[f.a])
	case kCIDR:
		return v.cidrValue(p, x, f.a == 1)
	case kDomain:
		return v.domainValue(p, x)
	case kTool:
		return v.toolValue(p, x)
	case kList:
		return v.listValue(p, f, x)
	case kObj:
		o := v.obj(p, x, f.sub)
		return o, o != nil
	}
	return nil, false
}

func (v *validator) listValue(p string, f *field, x any) (any, bool) {
	arr, ok := v.array(p, x, int(f.a), int(f.b))
	if !ok {
		return nil, false
	}
	out := []any{}
	seen := map[any]bool{}
	for i, it := range arr {
		q := idx(p, i)
		val, ok := v.value(q, f.item, it)
		if !ok || val == nil {
			continue
		}
		if f.has(fUniq) {
			if seen[val] {
				v.add(q, vault.CodeDuplicate)
				continue
			}
			seen[val] = true
		}
		out = append(out, val)
	}
	return out, true
}
