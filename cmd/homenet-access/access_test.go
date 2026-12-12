// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"strings"
	"testing"
)

func TestRuleOwnership(t *testing.T) {
	for _, s := range []string{`drop comment "hnaccess:boot"`, `--comment hnaccess:1-0123456789abcdef -j DROP`} {
		if !owned(line{Text: s}) {
			t.Fatal("ignored managed rule")
		}
	}
	for _, s := range []string{`drop comment "hnaccess:boot other"`, `--comment hnaccess:1-0123456789abcdef2 -j DROP`, `comment "hnaccess:unrelated"`} {
		if owned(line{Text: s}) {
			t.Fatal("would remove unrelated rule")
		}
	}
}

func TestObservationScopedToOneRequest(t *testing.T) {
	a := observe(nil, false)
	a.links["wg0"] = link{Gateway: "10.0.0.1"}
	if a.device("wg0", profile{}).Gateway != "10.0.0.1" {
		t.Fatal("lost snapshot")
	}
	if _, ok := observe(nil, false).links["wg0"]; ok {
		t.Fatal("leaked previous snapshot")
	}
}

func TestSpecificIdentity(t *testing.T) {
	p := profile{"wg", "srv", "br-lan", map[string]grant{"10.0.1.1": {Identity: "a", LAN: []string{"192.168.0.3/32"}}}}
	l := link{"srv", "10.0.1.2", map[string]string{"10.0.1.1": "a", "10.0.1.3": "b"}, nil}
	v := access(p, l, true)
	if len(v.Clients["10.0.1.1"]) != 1 || len(v.Clients["10.0.1.3"]) != 0 {
		t.Fatal(v)
	}
	l.Peers["10.0.1.1"] = "new"
	if len(access(p, l, false).Clients["10.0.1.1"]) != 0 || attempt(func() { access(p, l, true) }) == nil {
		t.Fatal("identity reused")
	}
	l.Server = "changed"
	if attempt(func() { access(p, l, false) }) == nil {
		t.Fatal("server changed")
	}
}

func TestGrantBoundToRevisionAndLiveIdentity(t *testing.T) {
	p := profile{"wg", "srv", "br-lan", map[string]grant{"10.0.1.1": {Identity: "a", LAN: []string{"192.168.0.3/32"}}}}
	l := link{"srv", "10.0.1.2", map[string]string{"10.0.1.1": "a", "10.0.1.3": "b"}, nil}
	u := update{Device: "home", Peer: "10.0.1.3", Revision: revision("home", p, l), LAN: []string{"192.168.0.7/32"}}
	next := u.apply(p, l)
	if len(next.Clients) != 2 || len(p.Clients) != 1 {
		t.Fatal("overwrote rollback data")
	}
	if attempt(func() { u.apply(next, l) }) == nil {
		t.Fatal("stale revision accepted")
	}
	u.Revision = revision("home", next, l)
	u.LAN = []string{}
	if len(u.apply(next, l).Clients) != 1 {
		t.Fatal("revocation")
	}
	l.Peers[u.Peer] = "new"
	if attempt(func() { u.apply(next, l) }) == nil {
		t.Fatal("identity changed")
	}
}

func TestReturnPathBarrier(t *testing.T) {
	p := plan{}
	p.attach("wgA", "br-lan", core{"utun", "7874", "0x162", "198.18.0.10"}, view{Clients: map[string][]string{"10.0.1.1": {}}}, nil)
	rs := p["filter FORWARD"]
	if rs[len(rs)-2].Legacy != "-o wgA -j DROP" || rs[len(rs)-2].Native != "oifname \"wgA\" drop" {
		t.Fatal("missing reverse barrier")
	}
	for _, r := range rs {
		if strings.Contains(r.Legacy, "-i br-lan") {
			t.Fatal("LAN access after revocation")
		}
	}
}
func TestRejectInvalid(t *testing.T) {
	for _, n := range []string{"0.0.0.0/0", "192.168.1.1/24", "fd00::/64", "198.18.0.0/16", "1.1.1.1/32"} {
		if attempt(func() { network(n) }) == nil {
			t.Fatal(n)
		}
	}
	for _, n := range []string{"../x", "wg+", "wg a", "-h", "lo", "all"} {
		if attempt(func() { iface(n) }) == nil {
			t.Fatal(n)
		}
	}
}
func TestCombinedOrder(t *testing.T) {
	c := core{"utun", "7874", "0x162", "198.18.0.10"}
	p := plan{}
	for _, dev := range []string{"wgA", "wgB"} {
		p.attach(dev, "br-lan", c, view{Clients: map[string][]string{"10.0.1.1": {"192.168.0.2/32"}, "10.0.1.3": {}}}, nil)
	}
	for _, fw4 := range []bool{false, true} {
		s := snapshot{}
		for chain, rs := range p {
			for i, r := range rs {
				text := r.Legacy + " --comment " + id(i, r)
				if fw4 {
					text = r.Native + " comment " + encode(id(i, r))
				}
				s[chain] = append(s[chain], line{text, "1"})
			}
		}
		sig := s.signature(p)
		if sig == "" {
			t.Fatal("joint verification")
		}
		k := "filter INPUT"
		s[k][0].Text = strings.Replace(s[k][0].Text, "7874", "8090", 1)
		if sig == s.signature(p) {
			t.Fatal("expression changed")
		}
		s[k] = append([]line{{"foreign", "0"}}, s[k]...)
		if s.signature(p) != "" {
			t.Fatal("displaced")
		}
	}
}
