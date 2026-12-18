// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"strings"
	"testing"
)

type inventoryOnly []string

func (s inventoryOnly) devices() []string { return s }

func TestObservationOnlyAdapter(t *testing.T) {
	const d = "wg_home"
	l := link{"server", "10.0.0.1", map[string]string{"10.0.0.2": "client"}, nil}
	a := simulateDevices(t, map[string]link{d: l})
	adapters["read"] = inventoryOnly{"readonly", "lo", "all", "../x"}
	if ls := candidates(); len(ls) != 2 || ls["readonly"] != "read" || ls[d] != "mock" {
		t.Fatal("unexpected discovery")
	}
	if names := summary(nil)["available"].([]string); len(names) != 1 || names[0] != d || a.reads != 0 {
		t.Fatal("inventory read expanded permissions or read client data")
	}
	if attempt(func() { driver("read") }) == nil {
		t.Fatal("read-only adapter opened for management")
	}
	ps := profiles{d: {"mock", l.Server, "lan", map[string]grant{}}}
	if _, _, e := simulatedPlan(ps); e != nil {
		t.Fatal("confirmed interface not found")
	}
	// The observer can never activate a link, even if its name looks like WG.
	// A duplicate claim must suspend an already-managed interface as well.
	adapters["read"] = inventoryOnly{d}
	if _, v, err := simulatedPlan(ps); err == nil || v[d].Gateway != "" || a.reads != 1 {
		t.Fatal("ambiguous claim not isolated")
	}
	delete(a.links, d)
	if _, v, err := simulatedPlan(ps); err == nil || v[d].Revision != "" {
		t.Fatal("different owner inherited an authorization")
	}
}

func TestDriverIdentityContract(t *testing.T) {
	const gw, h = "10.0.0.1", "10.0.0.2"
	mock := simulateDevices(t, map[string]link{})
	read := func(l link) any {
		mock.links["lab"] = l
		return attempt(func() { observe(nil, false).device("lab", profile{Kind: "mock"}) })
	}
	for _, l := range []link{
		{"", gw, map[string]string{}, nil},
		{"one", gw, nil, nil},
		{"one", "192.0.2.2", map[string]string{}, nil},
		{"one", gw, map[string]string{h: ""}, nil},
		{"one", gw, map[string]string{h: "one"}, nil},
		{"one", gw, map[string]string{h: "a", "10.0.0.3": "a"}, nil},
		{"one", gw, map[string]string{gw: "a"}, nil},
		{"one", gw, map[string]string{"127.0.0.2": "a"}, nil},
	} {
		if read(l) == nil {
			t.Fatal("malformed identity accepted")
		}
	}
	if read(link{"one", gw, map[string]string{}, nil}) != nil {
		t.Fatal("the last peer must be removable")
	}
}

func TestWGEndpointConsistency(t *testing.T) {
	a, b := strings.Repeat("a", 44), strings.Repeat("b", 44)
	l := link{"server", "10.0.0.1", map[string]string{"10.0.0.2": sum(a)}, nil}
	for _, row := range []string{"", b + " (none)", a + " (none)\n" + a + " (none)", a + " (none)\n" + b + " (none)"} {
		if attempt(func() { l.endpoints("51820", row) }) == nil {
			t.Fatal("peer set changed while reading endpoints")
		}
	}
	l.endpoints("51820", a+" (none)")
	before := revision("wg0", profile{}, l)
	l.endpoints("51820", a+" 203.0.113.1:50231")
	if len(l.Outer) != 1 || revision("wg0", profile{}, l) != before {
		t.Fatal("an endpoint roam must not replace identity")
	}
}
