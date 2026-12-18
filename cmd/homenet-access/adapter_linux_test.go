// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A test-only driver. No devices, real routes or firewall commands are used.
type simulatedLinks struct {
	links map[string]link
	reads int
}

func (s *simulatedLinks) devices() []string { return keys(s.links) }
func (s *simulatedLinks) discover(dev string) link {
	s.reads++
	return s.links[dev]
}
func (*simulatedLinks) handshake(string, string) int64 { return -1 }
func (*simulatedLinks) checkAttach(string)             {}

func simulateDevices(t *testing.T, links map[string]link) *simulatedLinks {
	t.Helper()
	mock := &simulatedLinks{links: links}
	old := adapters
	adapters = map[string]adapter{"mock": mock}
	t.Cleanup(func() { adapters = old })
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "ip"), []byte("#!/bin/sh\necho dev utun\n"), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir)
	return mock
}

func simulatedPlan(ps profiles) (plan, map[string]view, any) {
	o := observe(nil, false)
	o.core = core{"utun", "7874", "0x162", "198.18.0.10"}
	return o.compile(ps, false)
}

func TestAccessUnderOverlap(t *testing.T) {
	links := map[string]link{
		"a": {"one", "10.1.0.1", map[string]string{"10.1.0.2": "first"}, nil},
		"b": {"two", "10.2.0.1", map[string]string{"10.2.0.2": "second"}, nil},
		"c": {"three", "10.3.0.1", map[string]string{"10.3.0.2": "third"}, nil},
	}
	mock := simulateDevices(t, links)
	ps := profiles{}
	for dev, l := range links {
		ps[dev] = profile{"mock", l.Server, "lan", map[string]grant{}}
	}
	original := links["b"]
	for _, l := range []link{
		{"two", "10.2.0.1", map[string]string{"10.1.0.2": "second"}, nil},
		{"two", "10.1.0.1", original.Peers, nil},
		{"two", "10.1.0.2", original.Peers, nil},
		{"one", "10.2.0.1", original.Peers, nil},
	} {
		links["b"] = l
		mock.reads = 0
		p, v, err := simulatedPlan(ps)
		if err == nil || v["a"].Gateway != "" || v["b"].Gateway != "" || v["c"].Gateway == "" || mock.reads != 3 {
			t.Fatalf("unordered conflict or repeated discovery: a=%t b=%t c=%t reads=%d",
				v["a"].Gateway != "", v["b"].Gateway != "", v["c"].Gateway != "", mock.reads)
		}
		for _, r := range p["filter FORWARD"] {
			if !strings.Contains(r.Legacy, "-i c ") && !strings.Contains(r.Legacy, "-o c ") &&
				(!strings.HasSuffix(r.Legacy, "-j DROP") || !strings.HasSuffix(r.Native, " drop")) {
				t.Fatal("overlapping address retained a forward or return path")
			}
		}
	}
	links["b"] = original
	if _, v, e := simulatedPlan(ps); e != nil || v["a"].Revision == "" || v["b"].Revision == "" {
		t.Fatal("did not return to original profiles after link recovery")
	}
}

func TestAccessHotplugAndRevocation(t *testing.T) {
	const d, h, n = "lab0", "10.2.0.2", "192.168.1.22/32"
	l := link{"one", "10.2.0.1", map[string]string{h: "client"}, nil}
	p := profile{"mock", l.Server, "lan", map[string]grant{h: {Identity: "client", LAN: []string{n}, Label: "Tablet"}}}
	ps := profiles{d: p}
	mock := simulateDevices(t, map[string]link{d: l})
	verify := func(granted bool) {
		t.Helper()
		r, v, e := simulatedPlan(ps)
		if e != nil || (len(v[d].Clients[h]) == 1) != granted || (v[d].Labels[h] == "Tablet") != granted {
			t.Fatal("wrong peer view", granted)
		}
		// Count both the outgoing grant and the corresponding return path.
		total := 0
		for _, line := range r["filter FORWARD"] {
			if strings.Contains(line.Legacy, n) && strings.Contains(line.Native, n) {
				total++
			}
		}
		if granted && total != 2 || !granted && total != 0 {
			t.Fatal("wrong forwarding rules", total)
		}
	}
	verify(true)
	delete(mock.links, d)
	if _, v, e := simulatedPlan(ps); e == nil || v[d].Gateway != "" {
		t.Fatal("absent interface kept its authorization")
	}
	mock.links[d] = link{"two", l.Gateway, l.Peers, nil}
	if _, v, e := simulatedPlan(ps); e == nil || v[d].Gateway != "" {
		t.Fatal("server replacement inherited the link")
	}
	mock.links[d] = link{"one", l.Gateway, map[string]string{h: "new-client"}, nil}
	verify(false)
	if err := attempt(func() { syncEdit(ps, "enable", d, false, l) }); err != "stale grant" {
		t.Fatal("identity change during activation was not rejected")
	}
	mock.links[d] = l
	verify(true)
	// A confirmed revocation survives unplugging even the original device.
	empty := ""
	u := update{Device: d, Peer: h, Revision: revision(d, p, l), LAN: []string{}, Label: &empty}
	ps[d] = u.apply(p, l)
	delete(mock.links, d)
	simulatedPlan(ps)
	mock.links[d] = l
	verify(false)
}
