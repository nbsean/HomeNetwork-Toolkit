// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestBindingLeaseChange(t *testing.T) {
	d, h, n := "wg0", "10.0.1.1", "192.168.0.2/32"
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.0.1/24")}
	hosts := map[string]section{"x": {"ip": "192.168.0.2", "name": "NAS", "mac": "02:01:02:03:04:05"}}
	old := bindingIndex(hosts, lan, "br-lan")
	if strings.Contains(encode(old), "02:01:02") || old.Pins[n] == "" {
		t.Fatal("raw address or no pin")
	}
	p := profile{"wg", "s", "br-lan", map[string]grant{}}
	l := link{"s", "10.0.1.2", map[string]string{h: "a", "10.0.1.3": "b"}, nil}
	u := update{Device: d, Peer: h, Revision: revision(d, p, l), LAN: []string{n}, Pins: old.Pins}
	a := pinUpdate(u, p, l, old.Pins)
	hosts["x"]["mac"] = "02:aa:01:02:03:04"
	changed := bindingIndex(hosts, lan, "br-lan")
	for _, pins := range []map[string]string{nil, changed.Pins} {
		if attempt(func() { pinUpdate(u, p, l, pins) }) == nil {
			t.Fatal("stale grant")
		}
		v := access(a, l, false)
		filterBindings(&v, a, l, pins)
		if len(v.Clients[h]) != 0 || len(v.Suspended[h]) != 1 {
			t.Fatal("not suspended")
		}
	}
	v := access(a, l, false)
	filterBindings(&v, a, l, old.Pins)
	if len(v.Clients[h]) != 1 {
		t.Fatal("stable mapping")
	}
	delete(l.Peers, h)
	u = update{Device: d, Peer: "10.0.1.3", Revision: revision(d, a, l), LAN: []string{n}}
	if len(staleGrants(u.apply(a, l), l)) != 1 {
		t.Fatal("stale cleanup")
	}
}
