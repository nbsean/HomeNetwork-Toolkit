package inbound

import (
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// The inbound block of the v4 config: `listeners:` (never a proxy: key,
// always rule: hn_in_<id>) and `sub-rules:` whose every set starts with the
// three destination isolation segments:
//
//  1. router_addrs + 127.0.0.0/8 + ::1/128 -> REJECT, no no-resolve (the
//     DNS rebinding guard: a name resolving to the router is refused too);
//  2. lan_allow -> DIRECT, no-resolve;
//  3. the other private / ULA / link-local ranges -> REJECT, no-resolve;
//
// then split_isolated appends the full main rule list (ending in
// MATCH,NO-MATCH) and home_direct appends MATCH,DIRECT.

// ErrRouterAddrs refuses a listener block without router addresses
// (fail-closed: no listener is ever emitted without segment 1).
var ErrRouterAddrs = errors.New("inbound_router_addrs")

// ErrBlock reports a sub-rule set that does not have the isolation shape.
var ErrBlock = errors.New("inbound_isolation")

func cidrRule(p, target string, noResolve bool) string {
	typ := "IP-CIDR"
	if strings.Contains(p, ":") {
		typ = "IP-CIDR6"
	}
	s := typ + "," + p + "," + target
	if noResolve {
		s += ",no-resolve"
	}
	return s
}

// Prefix is the three-segment isolation prefix.
func Prefix(router []netip.Prefix, lanAllow []string) []string {
	var out []string
	for _, p := range router {
		out = append(out, cidrRule(p.String(), "REJECT", false))
	}
	for _, p := range loopbackNets {
		out = append(out, cidrRule(p, "REJECT", false))
	}
	for _, p := range lanAllow {
		out = append(out, cidrRule(p, "DIRECT", true))
	}
	for _, p := range isolatedNets {
		out = append(out, cidrRule(p, "REJECT", true))
	}
	return out
}

// SubRules is the full rule set of one listener.
func SubRules(l Listener, router []netip.Prefix, lanAllow, main []string) []string {
	out := Prefix(router, lanAllow)
	if l.Route == "home_direct" {
		return append(out, "MATCH,DIRECT")
	}
	return append(out, main...)
}

// CheckSubRule verifies the isolation shape of one rule set: segment 1
// (REJECT without no-resolve, both loopback ranges present), segment 2
// (DIRECT with no-resolve), segment 3 (exactly the isolated ranges, REJECT
// with no-resolve) and a single final MATCH.
func CheckSubRule(rules []string) error {
	i, loop := 0, 0
	for ; i < len(rules) && isCIDR(rules[i]) && strings.HasSuffix(rules[i], ",REJECT"); i++ {
		for _, p := range loopbackNets {
			if rules[i] == cidrRule(p, "REJECT", false) {
				loop++
			}
		}
	}
	if loop != len(loopbackNets) {
		return ErrBlock
	}
	for ; i < len(rules) && isCIDR(rules[i]) && strings.HasSuffix(rules[i], ",DIRECT,no-resolve"); i++ {
	}
	for _, p := range isolatedNets {
		if i >= len(rules) || rules[i] != cidrRule(p, "REJECT", true) {
			return ErrBlock
		}
		i++
	}
	for j := i; j < len(rules); j++ {
		if strings.HasPrefix(rules[j], "MATCH,") != (j == len(rules)-1) {
			return ErrBlock
		}
	}
	if i >= len(rules) {
		return ErrBlock
	}
	return nil
}

func isCIDR(r string) bool {
	return strings.HasPrefix(r, "IP-CIDR,") || strings.HasPrefix(r, "IP-CIDR6,")
}

func q(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// Block is the emitted inbound text plus its structure for the checks.
type Block struct {
	Text     string
	SubRules map[string][]string
}

// Build emits the listeners and sub-rules. router must be non-empty;
// every listener needs its credential (and certificate) in the vault.
func Build(ls []Listener, st *vault.Store, router []netip.Prefix, lanAllow, main []string) (Block, error) {
	if len(router) == 0 {
		return Block{}, ErrRouterAddrs
	}
	b := Block{SubRules: map[string][]string{}}
	var w strings.Builder
	w.WriteString("listeners:\n")
	for _, l := range ls {
		if err := CheckListener(l); err != nil {
			return Block{}, err
		}
		f, err := Cred(l, st)
		if err != nil {
			return Block{}, err
		}
		if err := listenerText(&w, l, f, st); err != nil {
			return Block{}, err
		}
		b.SubRules[l.Name()] = SubRules(l, router, lanAllow, main)
	}
	w.WriteString("sub-rules:\n")
	names := make([]string, 0, len(b.SubRules))
	for n := range b.SubRules {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w.WriteString("  " + n + ":\n")
		for _, r := range b.SubRules[n] {
			w.WriteString("    - " + q(r) + "\n")
		}
	}
	b.Text = w.String()
	return b, nil
}

// listenerText renders one listener from the protocol table; the cert
// pair is appended for cert protocols.
func listenerText(w *strings.Builder, l Listener, f map[string]string, st *vault.Store) error {
	p := protoOf(l.Protocol)
	v := map[string]string{"name": l.Name(), "type": p.ltype, "port": strconv.Itoa(l.Port), "listen": l.Listen,
		"dest": l.Dest, "flow": realityFlow}
	for k, x := range f {
		v[k] = x
	}
	if l.CertRef != "" {
		c, ok := st.Cred(l.CertRef)
		if !ok || c.Type != vault.TypePEMPair || c.Fields["cert"] == "" || c.Fields["key"] == "" {
			return ErrCert
		}
		v["cert"], v["key"] = c.Fields["cert"], c.Fields["key"]
	}
	w.WriteString(expand(listenerHead+p.listener+certTail, v, map[string][]string{"sni": l.SNI}))
	return nil
}
