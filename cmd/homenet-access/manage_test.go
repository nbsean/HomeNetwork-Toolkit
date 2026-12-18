// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"net/netip"
	"strconv"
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

func TestConfiguredFlowOffload(t *testing.T) {
	d := section{".type": "defaults"}
	rows := map[string]section{"defaults": d, "wg": {".type": "zone", "flow_offloading": "1"}}
	if offload(nil) != "unknown" || offload(rows) != "unknown" {
		t.Fatal("missing setting interpreted as disabled")
	}
	for _, tc := range []struct{ sw, hw, want string }{
		{"1", "1", "hardware"}, {"1", "0", "software"}, {"0", "0", "off"},
		{"0", "1", "unknown"}, {"?", "0", "unknown"}, {"1", "?", "unknown"},
	} {
		d["flow_offloading"], d["flow_offloading_hw"] = tc.sw, tc.hw
		if offload(rows) != tc.want {
			t.Error("unexpected offload mode", tc)
		}
	}
	delete(d, "flow_offloading_hw")
	if offload(rows) != "software" {
		t.Fatal("software without hardware option")
	}
	rows["other"] = section{".type": "defaults", "flow_offloading": "1"}
	if offload(rows) != "unknown" {
		t.Fatal("ambiguous defaults")
	}
}

func TestOnlyVerifiedGrantsAreReported(t *testing.T) {
	const h = "10.1.0.2"
	p := profile{Clients: map[string]grant{h: {Identity: "client"}}}
	l := link{Peers: map[string]string{h: "client"}}
	out := map[string]any{}
	if authorization(out, p, l, h, view{}) != "unknown" || len(out) != 0 {
		t.Fatal("unverified rules")
	}
	v := view{Clients: map[string][]string{h: {}}, Suspended: map[string][]string{}}
	if authorization(out, p, l, h, v) != "none" || out["grants"] != 0 || out["paused"] != 0 {
		t.Fatal("no LAN networks")
	}
	v.Suspended[h] = []string{"192.168.2.1/32"}
	if authorization(out, p, l, h, v) != "paused" || out["paused"] != 1 {
		t.Fatal("paused binding")
	}
	v.Clients[h] = []string{"192.168.2.2/32"}
	if authorization(out, p, l, h, v) != "active" || out["paused"] != 1 || out["grants"] != 1 || len(out) != 2 {
		t.Fatal("mixed grant counts")
	}
	l.Peers[h] = "new-client"
	out = map[string]any{}
	if authorization(out, p, l, h, v) != "replaced" || len(out) != 0 {
		t.Fatal("replacement inherited grants")
	}
}
func TestAccessFailureIsBounded(t *testing.T) {
	z := section{".type": "zone", "name": "solo", "device": "wg0", "input": "DROP", "forward": "REJECT"}
	for _, c := range []struct {
		err  any
		want string
	}{
		{attempt(func() { zoneFor("wg0", nil) }), "dedicated"},
		{attempt(func() {
			zoneFor("wg0", map[string]section{"a": z, "b": {".type": "forwarding", "src": "solo", "dest": "lan"}})
		}), "exceptions"},
		{"inactive firewall zone", "inactive"}, {"missing WG identity", "identity"},
		{"LAN overlap", "overlap"}, {"no active peers", "no_peers"},
		{"unknown error containing private diagnostics", ""}, {nil, ""}, {[]byte("private"), ""},
	} {
		o := map[string]any{}
		accessDetail(o, c.err)
		if c.want == "" && len(o) != 0 || c.want != "" && o["detail"] != c.want {
			t.Fatal("unexpected detail", o)
		}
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
	v := bindingIndex(r, []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}, "br-lan", nil).Hosts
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

func TestStalePreviewIsRedacted(t *testing.T) {
	p := profile{Server: "server", Clients: map[string]grant{
		"10.2.3.4": {Label: "Phone", Identity: "secret-key"},
		"10.2.3.5": {Identity: "other-key"},
		"10.2.3.6": {Identity: "valid-key"},
	}}
	l := link{Server: "server", Peers: map[string]string{"10.2.3.5": "new-key", "10.2.3.6": "valid-key"}}
	out := request{}.staleSummary(p, l, staleGrants(p, l), "test")
	peers := out["peers"].([]map[string]string)
	if len(peers) != 2 || peers[0]["reason"] != "missing" || peers[1]["reason"] != "replaced" ||
		len(peers[0]) != 3 || len(peers[1]) != 3 || peers[0]["label"] != "Phone" {
		t.Fatal("expected address, label and reason only")
	}
}

func TestStalePagesRequireUnchangedIdentity(t *testing.T) {
	p := profile{Server: "s", Clients: map[string]grant{}}
	l := link{Server: "s", Peers: map[string]string{"10.2.3.18": "ok"}}
	for i := 1; i <= 18; i++ {
		p.Clients["10.2.3."+strconv.Itoa(i)] = grant{Identity: "ok"}
	}
	u := request{Device: "wg1"}
	read := func() map[string]any {
		return u.staleSummary(p, l, staleGrants(p, l), revision(u.Device, p, l))
	}
	first := read()
	if first["count"] != 17 || len(first["peers"].([]map[string]string)) != 16 {
		t.Fatal("first page must be bounded")
	}
	u.Offset = 16
	if attempt(func() { read() }) == nil {
		t.Fatal("missing revision")
	}
	u.Revision = first["revision"].(string)
	last := read()
	all := append(first["peers"].([]map[string]string), last["peers"].([]map[string]string)...)
	seen := map[string]bool{}
	for _, row := range all {
		seen[row["peer"]] = true
	}
	if last["offset"] != 16 || len(all) != 17 || len(seen) != 17 || seen["10.2.3.18"] {
		t.Fatal("wrong grant set")
	}
	for _, offset := range []int{-1, 1, 17, 32} {
		u.Offset = offset
		if attempt(func() { read() }) == nil {
			t.Fatal("invalid page accepted", offset)
		}
	}
	u.Offset = 16
	l.Peers["10.2.3.1"] = "replacement"
	if attempt(func() { read() }) == nil {
		t.Fatal("peer changed without changing stale count")
	}
}
