// Package inbound owns the external inbound (return-home) listeners of the
// v4 config: the listener and sub-rules isolation block, backend-only key
// generation, the router address parser for `ubus call network.interface
// dump`, and the four export views. Server private keys (Reality private
// key, cert_ref key) only ever go into the generated config; every export
// derives the Reality public key on the fly and never carries a private key.
// It never writes to process streams and never spawns anything.
package inbound

import (
	"errors"
	"net/netip"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Static tables (every open choice lives here).
const (
	// NamePrefix names both the listener and its sub-rule set.
	NamePrefix = "hn_in_"
	// realityFlow is the only VLESS flow used (not part of intent).
	realityFlow = "xtls-rprx-vision"
	// Reality camouflage defaults (design decision, overridable per listener).
	defaultRealityDest = "www.apple.com:443"
	defaultRealitySNI  = "www.apple.com"
	// DefaultSSCipher is the ss2022 cipher used when none is requested.
	DefaultSSCipher = "2022-blake3-aes-128-gcm"
	// Notice is the static export hint (T-C V2-4: second sentence appended).
	Notice = "绝不修改防火墙，WAN 端口须手动放行；便携 YAML 的国内直连仅含 DOMAIN-SUFFIX,cn 与 GEOIP,CN 精简规则"
)

// isolatedNets is segment 3 of the isolation prefix (private and ULA
// ranges other than lan_allow), always REJECT with no-resolve.
var isolatedNets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"}

// loopbackNets join router_addrs in segment 1 (REJECT, never no-resolve).
var loopbackNets = []string{"127.0.0.0/8", "::1/128"}

// Listener is one validated intent listener reduced to what is emitted.
type Listener struct {
	ID, Mode, Protocol, Listen, Route string
	CertRef, CredRef, EndpointRef     string
	Dest                              string
	SNI                               []string
	Port                              int
}

// Name is the listener and sub-rule name.
func (l Listener) Name() string { return NamePrefix + l.ID }

// Listeners returns the listeners of an enabled inbound section (nil when
// the section is disabled or empty).
func Listeners(doc map[string]any) []Listener {
	in, _ := doc["inbound"].(map[string]any)
	if in == nil || in["enabled"] != true {
		return nil
	}
	var out []Listener
	for _, x := range list(in["listeners"]) {
		m, _ := x.(map[string]any)
		l := Listener{ID: str(m["id"]), Mode: str(m["mode"]), Protocol: str(m["protocol"]), Listen: str(m["listen"]),
			Route: str(m["route_mode"]), CertRef: str(m["cert_ref"]), CredRef: str(m["cred_ref"]),
			EndpointRef: str(m["endpoint_ref"]), Dest: str(m["reality_dest"]), Port: num(m["port"])}
		for _, s := range list(m["reality_server_names"]) {
			l.SNI = append(l.SNI, str(s))
		}
		if l.Route == "" {
			l.Route = "split_isolated"
		}
		if l.Protocol == "vless-reality" {
			if l.Dest == "" {
				l.Dest = defaultRealityDest
			}
			if len(l.SNI) == 0 {
				l.SNI = []string{defaultRealitySNI}
			}
		}
		out = append(out, l)
	}
	return out
}

// LANAllow returns inbound.lan_allow.
func LANAllow(doc map[string]any) []string {
	in, _ := doc["inbound"].(map[string]any)
	var out []string
	for _, x := range list(in["lan_allow"]) {
		out = append(out, str(x))
	}
	return out
}

func list(x any) []any {
	l, _ := x.([]any)
	return l
}

func str(x any) string {
	s, _ := x.(string)
	return s
}

func num(x any) int {
	switch n := x.(type) {
	case int:
		return n
	case float64:
		return int(n)
	case interface{ String() string }:
		v, _ := strconv.Atoi(n.String())
		return v
	}
	return 0
}

// Errors of the listener contract (codes only; never a value).
var (
	ErrMode     = errors.New("inbound_mode")
	ErrCred     = errors.New("inbound_cred")
	ErrCert     = errors.New("inbound_cert")
	ErrProtocol = errors.New("inbound_protocol")
)

// CheckListener re-checks the mode/protocol contract at compile time
// (defence in depth over intent validation): public listeners bind only to
// 0.0.0.0/:: with an encrypted protocol; local ones to loopback or a
// tunnel address (intent proved that); cert protocols carry a cert_ref.
func CheckListener(l Listener) error {
	spec, ok := intent.Protocol(l.Protocol)
	if !ok || !spec.Inbound() {
		return ErrProtocol
	}
	switch l.Mode {
	case "public":
		a, err := netip.ParseAddr(l.Listen)
		if err != nil || !a.IsUnspecified() || !spec.PublicOK() {
			return ErrMode
		}
	case "local":
		if a, err := netip.ParseAddr(l.Listen); err != nil || a.IsUnspecified() {
			return ErrMode
		}
	default:
		return ErrMode
	}
	if spec.NeedsCert() != (l.CertRef != "") {
		return ErrCert
	}
	return nil
}

// Cred resolves and checks the listener credential: an inbound_cred of the
// same protocol with every required field (every listener authenticates).
// (public_key is never stored: it is derived from private_key on use.)
func Cred(l Listener, st *vault.Store) (map[string]string, error) {
	c, ok := st.Cred(l.CredRef)
	p := protoOf(l.Protocol)
	if l.CredRef == "" || !ok || p == nil || c.Type != vault.TypeInboundCred || c.Fields["protocol"] != l.Protocol {
		return nil, ErrCred
	}
	for _, k := range p.fields {
		if c.Fields[k] == "" {
			return nil, ErrCred
		}
	}
	if l.Protocol == "ss2022" && SSKeyLen(c.Fields["cipher"]) == 0 {
		return nil, ErrCred
	}
	return c.Fields, nil
}
