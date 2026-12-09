package compiler

import (
	"sort"
	"testing"
)

// v2.5.0: the proxy name shows the node label the console shows, so the generated
// config is readable (US-ex_vr_443 instead of US-Self-Direct-nz5f63b4c69d).
func TestProxyLabel(t *testing.T) {
	for in, want := range map[string]string{
		"ex_vr_443":                    "ex_vr_443",
		"JP-Tokyo-1":                   "JP-Tokyo-1",
		"a b":                          "a_b",
		"节点":                           "",
		"jp 节点 1":                      "jp____1",
		"_x_":                          "x",
		"0123456789012345678901234567": "012345678901234567890123",
	} {
		if got := proxyLabel(in); got != want {
			t.Errorf("proxyLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSelfNodeNameUsesTheLabel(t *testing.T) {
	p := &plan{nameUsed: map[string]bool{}}
	direct := func(id string) selfNode { return selfNode{id: id, region: "US", mode: "direct"} }
	relay := func(id string) selfNode { return selfNode{id: id, region: "JP", mode: "relay"} }

	if got := p.selfNodeName(direct("nz5f63b4c69d"), "ex_vr_443"); got != "US-Self-Direct-ex_vr_443" {
		t.Errorf("labelled direct node = %q", got)
	}
	if got := p.selfNodeName(relay("nz77"), "jp-1 节点"); got != "JP-Self-Relay-jp-1" {
		t.Errorf("labelled relay node = %q", got)
	}
	// a label already taken by another node falls back to the id (names stay unique)
	if got := p.selfNodeName(direct("nz9999"), "ex_vr_443"); got != "US-Self-Direct-nz9999" {
		t.Errorf("duplicate label = %q", got)
	}
	// no label, or a label equal to the id: the previous names, byte for byte
	if got := p.selfNodeName(selfNode{id: "hk1", region: "HK"}, ""); got != "HK-Self-Direct-hk1" {
		t.Errorf("unlabelled node = %q", got)
	}
	if got := p.selfNodeName(direct("hk2"), "hk2"); got != "US-Self-Direct-hk2" {
		t.Errorf("label == id = %q", got)
	}
	// a label that sanitises to nothing also falls back to the id
	if got := p.selfNodeName(direct("us9"), "节点"); got != "US-Self-Direct-us9" {
		t.Errorf("empty-after-sanitise label = %q", got)
	}
}

// v2.5.0 review: a label must never occupy the name another node falls back to,
// in either insertion order (two identical proxy names fail the core's check).
func TestSelfNodeNamesStayUniqueWhenALabelMatchesAnotherID(t *testing.T) {
	labelled := selfNode{id: "nz1", region: "US", mode: "direct"}
	byID := selfNode{id: "hk2", region: "US", mode: "direct"}
	for _, order := range [][2]selfNode{{labelled, byID}, {byID, labelled}} {
		p := &plan{nameUsed: map[string]bool{}}
		p.registerSelfFallbacks([]selfNode{order[0], order[1]})
		a := p.selfNodeName(order[0], "hk2")
		b := p.selfNodeName(order[1], "")
		if a == b {
			t.Fatalf("duplicate proxy name %q (order %s first)", a, order[0].id)
		}
		got := []string{a, b}
		sort.Strings(got)
		want := []string{"US-Self-Direct-hk2", "US-Self-Direct-nz1"}
		if got[0] != want[0] || got[1] != want[1] {
			t.Errorf("names = %v, want %v", got, want)
		}
	}
}
