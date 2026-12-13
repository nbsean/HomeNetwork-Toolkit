// SPDX-License-Identifier: GPL-3.0-or-later
// Package accesspolicy defines the address boundaries shared by listener
// validation, isolation rules and the optional interface manager.
package accesspolicy

import "net/netip"

const (
	ULA     = "fc00::/7"
	Loop4   = "127.0.0.0/8"
	Link4   = "169.254.0.0/16"
	Carrier = "100.64.0.0/10"
)

// Return fresh slices so a renderer can append its extra denials safely.
func Private4() []string  { return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", Carrier} }
func Loopbacks() []string { return []string{Loop4, "::1/128"} }
func Isolated() []string  { return append(Private4(), Link4, ULA, "fe80::/10") }
func InterfaceDenials() []string {
	return append(Private4(), "0.0.0.0/8", Loop4, Link4, "224.0.0.0/4", "240.0.0.0/4")
}

var ranges = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range append(Private4(), ULA) {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func Private(p netip.Prefix) bool {
	for _, n := range ranges {
		if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
