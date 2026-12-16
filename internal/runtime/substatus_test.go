// SPDX-License-Identifier: GPL-3.0-or-later

package runtime

import (
	"encoding/json"
	"strings"
	"testing"
)

// v2.1.3: sub_* providers only; counts, times and subscription numbers;
// never a node name, a server or a URL.
func TestParseSubStatus(t *testing.T) {
	body := `{"providers":{
	  "default":{"proxies":[{"name":"DIRECT","alive":true}]},
	  "self-host-hk":{"proxies":[{"name":"HK-Self-Direct-a","alive":true}],"vehicleType":"File"},
	  "sub_b":{"vehicleType":"HTTP","updatedAt":"2026-12-06T12:09:03Z","subscriptionInfo":{"Upload":0,"Download":51109654500,"Total":268435456000,"Expire":1798473599},
	    "proxies":[{"name":"node-secret-name-1","alive":true,"server":"203.0.113.9"},{"name":"n2","alive":false}]},
	  "sub_a":{"vehicleType":"HTTP","updatedAt":"0001-01-01T00:00:00Z","proxies":[]}
	}}`
	subs, ok := ParseSubStatus(body)
	if !ok || len(subs) != 2 {
		t.Fatalf("subs %v %v", subs, ok)
	}
	a, b := subs[0], subs[1]
	if a.ID != "a" || a.Nodes != 0 || a.UpdatedAt != "" || a.Total != -1 || a.Expire != -1 {
		t.Fatalf("a %+v", a)
	}
	if b.ID != "b" || b.Nodes != 2 || b.Alive != 1 || b.UpdatedAt != "2026-12-06T12:09:03Z" ||
		b.Upload != 0 || b.Download != 51109654500 || b.Total != 268435456000 || b.Expire != 1798473599 {
		t.Fatalf("b %+v", b)
	}
	out, _ := json.Marshal(subs)
	for _, bad := range []string{"node-secret-name-1", "203.0.113.9", "n2", "self-host", "DIRECT"} {
		if strings.Contains(string(out), bad) {
			t.Fatalf("leaked %q: %s", bad, out)
		}
	}
	if _, ok := ParseSubStatus("not json"); ok {
		t.Fatal("bad body accepted")
	}
}

func TestMembershipChangesAreCountsOnly(t *testing.T) {
	snap := func(nodes string) SubMembership {
		_, s := SubSnapshot(`{"providers":{"sub_x":{"proxies":[`+nodes+`]}}}`, "x")
		return s
	}
	a := snap(`{"name":"hidden1"},{"name":"hidden1"},{"name":"same"}`)
	b := snap(`{"name":"hidden2"},{"name":"same"},{"name":"hidden1"}`)
	if added, removed, ok := a.Changes(b); !ok || added != 1 || removed != 1 {
		t.Fatal("replacement or duplicate count lost")
	}
	if _, _, ok := a.Changes(snap(`{"alive":true}`)); ok {
		t.Fatal("missing names counted")
	}
	if raw, _ := json.Marshal(a); string(raw) != "{}" {
		t.Fatal("membership leaked")
	}
}

func TestRegionalStatus(t *testing.T) {
	body := `{"providers":{"sub_a":{"proxies":[{"name":"private日本","alive":true},{"name":"Osaka jp","alive":false},{"name":"香港 node","alive":false}]},"sub_b":{"proxies":[{"name":"missing"}]}}}`
	subs, ok := RegionalStatus(body)
	if !ok || len(subs) != 2 || len(subs[0].Regions) != 8 || subs[0].Regions["JP"] != [2]int{1, 2} || subs[0].Regions["HK"] != [2]int{0, 1} || subs[0].Regions["US"] != [2]int{} || subs[1].Regions != nil {
		t.Fatal(subs)
	}
	raw, _ := json.Marshal(subs)
	if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "missing") {
		t.Fatal("unexpected provider label")
	}
	old, _ := ParseSubStatus(body)
	if old[0].Regions != nil {
		t.Fatal("unrequested statistics")
	}
}
