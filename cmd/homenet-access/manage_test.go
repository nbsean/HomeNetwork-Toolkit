// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"net/netip"
	"testing"
)

func TestWizardZone(t *testing.T) {
	z := section{".type": "zone", "name": "guest", "network": "wg0", "input": "DROP", "forward": "REJECT"}
	rows := map[string]section{"a": z}
	if zoneFor("wg0", rows) != "guest" {
		t.Fatal("zone")
	}
	for _, bad := range []section{
		{".type": "forwarding", "src": "guest", "dest": "lan"},
		{".type": "rule", "src": "guest", "target": "ACCEPT"},
		{".type": "zone", "name": "wan", "device": "wg0", "input": "DROP", "forward": "DROP"},
	} {
		rows["b"] = bad
		if attempt(func() { zoneFor("wg0", rows) }) == nil {
			t.Fatal("permissive or ambiguous zone")
		}
	}
	delete(rows, "b")
	z["network"] = []any{"wg0", "lan"}
	if attempt(func() { zoneFor("wg0", rows) }) == nil {
		t.Fatal("shared zone")
	}
}
func TestBoundDevicePicker(t *testing.T) {
	r := map[string]section{}
	for _, h := range []string{"192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5", "192.168.2.2"} {
		r[h] = section{"ip": h, "name": "NAS", "mac": "02:00:00:00:00:01"}
	}
	r["dup"] = r["192.168.1.3"]
	r["192.168.1.4"]["ignore"] = "1"
	delete(r["192.168.1.5"], "mac")
	v := reservations(r, []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")})
	if len(v) != 1 || v["192.168.1.2"] != "NAS" {
		t.Fatal(v)
	}
}
func TestNameStaysWithPeer(t *testing.T) {
	p := profile{"wg", "s", "br-lan", map[string]grant{}}
	l := link{"s", "10.1.0.1", map[string]string{"10.1.0.2": "A"}, nil}
	name := "Phone 1"
	u := update{Device: "wg1", Peer: "10.1.0.2", Revision: revision("wg1", p, l), LAN: []string{}, Label: &name}
	p = u.apply(p, l)
	if access(p, l, true).Labels[u.Peer] != name {
		t.Fatal("missing label")
	}
	l.Peers[u.Peer] = "B"
	if len(access(p, l, false).Labels) > 0 {
		t.Fatal("reused address inherited name")
	}
	if attempt(func() { label("<bad>") }) == nil {
		t.Fatal("unsafe name")
	}
}
