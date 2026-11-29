package intent

import "encoding/json"

// ProtocolSpec is the compile-time protocol registry entry (no reflection):
// each inbound/outbound protocol declares its fields, credential handling,
// render capabilities and minimum core version in one place. Later stages
// add generators and renderers behind the same interface.
type ProtocolSpec interface {
	Name() string
	// MinCore is the minimum Mihomo core version that supports it.
	MinCore() string
	// Inbound / Outbound report the supported directions.
	Inbound() bool
	Outbound() bool
	// PublicOK reports whether a public (0.0.0.0 / ::) listener may use it.
	PublicOK() bool
	// NeedsCert reports a mandatory pem_pair cert_ref on the listener.
	NeedsCert() bool
	// CredFields lists the credential fields the backend generates for it;
	// PrivateFields are stripped from any export.
	CredFields() []string
	PrivateFields() []string
	// RendersYAML / RendersURI report the available render forms.
	RendersYAML() bool
	RendersURI() bool
}

// spec is the single concrete ProtocolSpec (static table data).
type spec struct {
	name, minCore                          string
	in, out, public, cert, yamlOut, uriOut bool
	cred, private                          []string
}

func (s *spec) Name() string            { return s.name }
func (s *spec) MinCore() string         { return s.minCore }
func (s *spec) Inbound() bool           { return s.in }
func (s *spec) Outbound() bool          { return s.out }
func (s *spec) PublicOK() bool          { return s.public }
func (s *spec) NeedsCert() bool         { return s.cert }
func (s *spec) CredFields() []string    { return append([]string(nil), s.cred...) }
func (s *spec) PrivateFields() []string { return append([]string(nil), s.private...) }
func (s *spec) RendersYAML() bool       { return s.yamlOut }
func (s *spec) RendersURI() bool        { return s.uriOut }

// baseCore is the oldest supported Mihomo core.
const baseCore = "v1.19.2"

// registry is the fixed protocol table, in a stable order.
var registry = [...]spec{
	{name: "ss2022", minCore: baseCore, in: true, public: true, yamlOut: true, uriOut: true, cred: []string{"cipher", "password"}},
	{name: "anytls", minCore: "v1.19.34", in: true, out: true, public: true, cert: true, yamlOut: true, uriOut: true, cred: []string{"password"}},
	{name: "trojan", minCore: baseCore, in: true, public: true, cert: true, yamlOut: true, uriOut: true, cred: []string{"password"}},
	{name: "vless-reality", minCore: baseCore, in: true, out: true, public: true, yamlOut: true, uriOut: true,
		cred: []string{"uuid", "private_key", "public_key", "short_id"}, private: []string{"private_key"}},
	{name: "socks", minCore: baseCore, in: true, yamlOut: true, cred: []string{"username", "password"}},
	{name: "mixed", minCore: baseCore, in: true, yamlOut: true, cred: []string{"username", "password"}},
}

// Protocols returns the registry in its fixed order.
func Protocols() []ProtocolSpec {
	out := make([]ProtocolSpec, len(registry))
	for i := range registry {
		out[i] = &registry[i]
	}
	return out
}

// Protocol looks a spec up by name.
func Protocol(name string) (ProtocolSpec, bool) {
	for i := range registry {
		if registry[i].name == name {
			return &registry[i], true
		}
	}
	return nil, false
}

// capabilitiesJSON is the capability negotiation payload: the protocol
// closed set with minimum core versions, feature switches (each later stage
// flips its own) and the limits. It is static data: no configuration or
// credential content. TestStaticPayloadsMatchTables pins it to the Go
// tables (registry, Max*, vault limits).
const capabilitiesJSON = `{"features":{"inbound_export":false,"intent_store":true,"nezha_pull":false,"secret_store":true,"v4_compiler":false,"vps_deploy":false},` +
	`"limits":{"airports":8,"custom_rules":256,"domain_list_entries":64,"intent_bytes":49152,"lan_allow":16,"listeners":4,"pool_members":16,"secrets_bytes":262144,"self_nodes":32,"self_pools":16,"tunnel_cidrs":16,"tunnels":16,"url_length":2048,"vps_whitelist":16},` +
	`"min_core":"v1.19.2","protocols":[` +
	`{"cert_required":false,"inbound":true,"min_core":"v1.19.2","name":"ss2022","outbound":false,"public":true},` +
	`{"cert_required":true,"inbound":true,"min_core":"v1.19.34","name":"anytls","outbound":true,"public":true},` +
	`{"cert_required":true,"inbound":true,"min_core":"v1.19.2","name":"trojan","outbound":false,"public":true},` +
	`{"cert_required":false,"inbound":true,"min_core":"v1.19.2","name":"vless-reality","outbound":true,"public":true},` +
	`{"cert_required":false,"inbound":true,"min_core":"v1.19.2","name":"socks","outbound":false,"public":false},` +
	`{"cert_required":false,"inbound":true,"min_core":"v1.19.2","name":"mixed","outbound":false,"public":false}],"schema_version":1}`

// enumsJSON is the closed value table clients use to build forms (pinned to
// the Go closed sets by TestStaticPayloadsMatchTables).
const enumsJSON = `{"error_codes":["required","unknown_key","type","range","count","pattern","enum","duplicate","ref_missing","ref_type","sensitive","conflict"],` +
	`"find_process_mode":["off","strict","always"],"geodata_loader":["memconservative","standard"],"listener_modes":["local","public"],` +
	`"listener_protocols":["ss2022","anytls","trojan","vless-reality","socks","mixed"],"nezha_tools":["meta.whoami","server.list","server.get","fs.read"],` +
	`"node_protocols":["vless-reality","anytls"],"pool_strategies":["fallback","url-test","load-balance"],"regions":["HK","TW","JP","SG","US","KR","GB","DE"],` +
	`"roles":["standard","low_cost","fallback"],"route_modes":["split_isolated","home_direct"],"rule_profile":["standard","no_adblock","minimal"],` +
	`"rule_targets":["DIRECT","REJECT","PROXY","LOW_COST","pool:<id>"],` +
	`"rule_types":["DOMAIN","DOMAIN-SUFFIX","DOMAIN-KEYWORD","IP-CIDR","IP-CIDR6","GEOSITE","GEOIP","DST-PORT","PROCESS-NAME"],` +
	`"secret_types":["url","token","node","domain_list","pem_pair","endpoint","inbound_cred"],"sensitive_fallback":["REJECT","PROXY"]}`

// Capabilities returns the static capability payload.
func Capabilities() json.RawMessage { return json.RawMessage(capabilitiesJSON) }

// Enums returns the static closed value table.
func Enums() json.RawMessage { return json.RawMessage(enumsJSON) }
