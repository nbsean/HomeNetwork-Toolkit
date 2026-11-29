package intent

import "github.com/nbsean/HomeNetwork-Toolkit/internal/vault"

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

func (s spec) Name() string            { return s.name }
func (s spec) MinCore() string         { return s.minCore }
func (s spec) Inbound() bool           { return s.in }
func (s spec) Outbound() bool          { return s.out }
func (s spec) PublicOK() bool          { return s.public }
func (s spec) NeedsCert() bool         { return s.cert }
func (s spec) CredFields() []string    { return append([]string(nil), s.cred...) }
func (s spec) PrivateFields() []string { return append([]string(nil), s.private...) }
func (s spec) RendersYAML() bool       { return s.yamlOut }
func (s spec) RendersURI() bool        { return s.uriOut }

// baseCore is the oldest supported Mihomo core.
const baseCore = "v1.19.2"

// registry is the fixed protocol table, in a stable order.
var registry = [...]ProtocolSpec{
	spec{name: "ss2022", minCore: baseCore, in: true, public: true, yamlOut: true, uriOut: true,
		cred: []string{"cipher", "password"}},
	spec{name: "anytls", minCore: "v1.19.34", in: true, out: true, public: true, cert: true, yamlOut: true, uriOut: true,
		cred: []string{"password"}},
	spec{name: "trojan", minCore: baseCore, in: true, public: true, cert: true, yamlOut: true, uriOut: true,
		cred: []string{"password"}},
	spec{name: "vless-reality", minCore: baseCore, in: true, out: true, public: true, yamlOut: true, uriOut: true,
		cred: []string{"uuid", "private_key", "public_key", "short_id"}, private: []string{"private_key"}},
	spec{name: "socks", minCore: baseCore, in: true, yamlOut: true, cred: []string{"username", "password"}},
	spec{name: "mixed", minCore: baseCore, in: true, yamlOut: true, cred: []string{"username", "password"}},
}

// Protocols returns the registry in its fixed order.
func Protocols() []ProtocolSpec { return append([]ProtocolSpec(nil), registry[:]...) }

// Protocol looks a spec up by name.
func Protocol(name string) (ProtocolSpec, bool) {
	for _, p := range registry {
		if p.Name() == name {
			return p, true
		}
	}
	return nil, false
}

// Feature switches advertised to clients. PR stages flip their own switch.
var features = [...]struct {
	name string
	on   bool
}{
	{"intent_store", true},
	{"secret_store", true},
	{"v4_compiler", false},
	{"inbound_export", false},
	{"nezha_pull", false},
	{"vps_deploy", false},
}

// Capabilities is the capability negotiation payload: protocol closed set
// with minimum core versions, feature switches, closed enums and limits. It
// is static data and never contains configuration or credential content.
func Capabilities() map[string]any {
	protos := []any{}
	for _, p := range registry {
		protos = append(protos, map[string]any{
			"name": p.Name(), "min_core": p.MinCore(), "inbound": p.Inbound(), "outbound": p.Outbound(),
			"public": p.PublicOK(), "cert_required": p.NeedsCert(),
		})
	}
	feat := map[string]any{}
	for _, f := range features {
		feat[f.name] = f.on
	}
	return map[string]any{
		"schema_version": SchemaVersion,
		"min_core":       baseCore,
		"protocols":      protos,
		"features":       feat,
		"limits": map[string]any{
			"airports": MaxAirports, "self_nodes": MaxSelfNodes, "self_pools": MaxSelfPools, "pool_members": MaxPoolMember,
			"custom_rules": MaxRules, "tunnels": MaxTunnels, "tunnel_cidrs": MaxTunnelCIDR, "lan_allow": MaxLANAllow,
			"listeners": MaxListeners, "vps_whitelist": MaxWhitelist, "intent_bytes": MaxFileBytes,
			"secrets_bytes": vault.MaxFileBytes, "domain_list_entries": vault.MaxDomainEntries, "url_length": vault.MaxURLLen,
		},
	}
}

// Enums is the closed value table clients use to build forms.
func Enums() map[string]any {
	return map[string]any{
		"regions": Regions, "roles": Roles, "pool_strategies": PoolStrategies, "rule_types": RuleTypes,
		"rule_targets":       []string{"DIRECT", "REJECT", "PROXY", "LOW_COST", "pool:<id>"},
		"listener_modes":     []string{"local", "public"},
		"listener_protocols": ListenerProtocols,
		"route_modes":        []string{"split_isolated", "home_direct"},
		"geodata_loader":     []string{"memconservative", "standard"},
		"find_process_mode":  []string{"off", "strict", "always"},
		"rule_profile":       []string{"standard", "no_adblock", "minimal"},
		"sensitive_fallback": []string{"REJECT", "PROXY"},
		"secret_types":       vault.Types,
		"node_protocols":     vault.NodeProtocols,
		"error_codes":        vault.FieldCodes,
		"nezha_tools":        DefaultNezhaTools,
	}
}
