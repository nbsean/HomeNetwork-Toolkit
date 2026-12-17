// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestBindingLeaseChange(t *testing.T) {
	d, h, n := "wg0", "10.0.1.1", "192.168.0.2/32"
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.0.1/24")}
	hosts := map[string]section{"x": {"ip": "192.168.0.2", "name": "NAS", "mac": "02:01:02:03:04:05"}}
	old := bindingIndex(hosts, lan, "br-lan", nil)
	if strings.Contains(encode(old), "02:01:02") || old.Pins[n] == "" {
		t.Fatal("raw address or no pin")
	}
	p := profile{"wg", "s", "br-lan", map[string]grant{}}
	l := link{"s", "10.0.1.2", map[string]string{h: "a", "10.0.1.3": "b"}, nil}
	u := update{Device: d, Peer: h, Revision: revision(d, p, l), LAN: []string{n}, Pins: old.Pins}
	a := pinUpdate(u, p, l, old.Pins)
	hosts["x"]["mac"] = "02:aa:01:02:03:04"
	changed := bindingIndex(hosts, lan, "br-lan", nil)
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

func TestBindingPickerLimitIndependentOfLivePins(t *testing.T) {
	rows := map[string]section{}
	for i := 2; i <= 70; i++ {
		ip := fmt.Sprintf("192.168.1.%d", i)
		rows[ip] = section{"ip": ip, "mac": fmt.Sprintf("02:01:02:03:04:%02x", i), "name": "NAS"}
	}
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}
	rows["dup"] = rows["192.168.1.2"]
	rows["192.168.1.3"]["mac"] = "01:00:00:00:00:01"
	n := "192.168.1.70/32"
	for i := 0; i < 8; i++ {
		d := bindingIndex(rows, lan, "lan", nil)
		if len(d.Pins) != 64 || d.Omitted != 3 || d.Pins[n] != "" ||
			d.Pins["192.168.1.67/32"] == "" || d.Pins["192.168.1.2/32"] != "" || d.Pins["192.168.1.3/32"] != "" {
			t.Fatal("unstable or ambiguous device")
		}
	}
	d := bindingIndex(rows, lan, "lan", map[string]bool{n: true})
	if d.Pins[n] == "" || len(d.Hosts) != 1 || strings.Contains(encode(d), "02:01") {
		t.Fatal("pin outside the picker lost or raw identifier exposed")
	}
}

func TestSuspendedRenameAndExplicitRebind(t *testing.T) {
	const h, n = "10.0.1.1", "192.168.0.2/32"
	p := profile{"wg", "s", "lan", map[string]grant{h: {Identity: "one", LAN: []string{n}, Pins: map[string]string{n: "old"}}}}
	l := link{"s", "10.0.1.2", map[string]string{h: "one"}, nil}
	name := "Tablet"
	u := update{Device: "wg", Peer: h, Revision: revision("wg", p, l), LAN: []string{n}, Label: &name, Pins: map[string]string{n: "keep"}}
	now := map[string]string{n: "new"}
	next := pinUpdate(u, p, l, now)
	v := access(next, l, true)
	filterBindings(&v, next, l, now)
	if len(v.Clients[h]) != 0 || len(v.Suspended[h]) != 1 || v.Labels[h] != name || next.Clients[h].Pins[n] != "old" {
		t.Fatal("rename rebound or dropped a suspended device")
	}
	if attempt(func() { pinUpdate(u, p, l, map[string]string{n: "old"}) }) == nil {
		t.Fatal("unexpectedly active binding should require refresh")
	}
	u.Pins[n] = "new"
	if pinUpdate(u, p, l, now).Clients[h].Pins[n] != "new" {
		t.Fatal("explicit selection failed")
	}
	u.Pins[n] = "keep"
	u.LAN = append(u.LAN, "192.168.0.0/24")
	if attempt(func() { pinUpdate(u, p, l, now) }) == nil {
		t.Fatal("covering subnet must not silently override suspension")
	}
	l.Peers[h] = "other"
	u.Revision = revision("wg", p, l)
	u.LAN = []string{n}
	if attempt(func() { pinUpdate(u, p, l, now) }) == nil {
		t.Fatal("new peer inherited previous binding")
	}
}
