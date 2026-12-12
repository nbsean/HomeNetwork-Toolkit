// SPDX-License-Identifier: GPL-3.0-or-later
package intent

import "testing"

func TestPlanServices(t *testing.T) {
	routes := map[string]any{"onedrive": "AI", "microsoft": "pool:manual"}
	p := map[string]any{"routes": routes, "target": "pool:manual", "profile": "standard", "parent": "microsoft", "pools": []any{"manual"}}
	r, ok := PlanServices(p)
	if !ok || r["take"].(map[string]string)["onedrive"] != "pool:manual" || r["take"].(map[string]string)["github"] != "pool:manual" || routes["onedrive"] != "AI" {
		t.Fatal("draft or default exceptions lost")
	}
	p["pools"] = []any{}
	if _, ok := PlanServices(p); ok {
		t.Fatal("unknown pool")
	}
	p["target"] = "pool:"
	p["parent"] = ""
	routes["microsoft"] = "pool:"
	if _, ok := PlanServices(p); !ok {
		t.Fatal("new pool preview")
	}
	p["target"] = "AI"
	p["parent"] = "google"
	p["profile"] = "minimal"
	p["routes"] = map[string]any{"google": "AI"}
	r, ok = PlanServices(p)
	if !ok || len(r["take"].(map[string]string)) != 0 {
		t.Fatal("minimal stream must stay inactive")
	}
	p["routes"] = map[string]any{"google": "AI", "../bad": "DIRECT"}
	if _, ok := PlanServices(p); ok {
		t.Fatal("unsafe service key")
	}
}
func TestServiceCatalog(t *testing.T) {
	for parent, children := range serviceChildren {
		if !KnownService(parent) {
			t.Fatal(parent)
		}
		for _, child := range children {
			if !KnownService(child) || !ServiceOverlaps(child, parent) || ServiceRank(child) >= ServiceRank(parent) {
				t.Fatal(parent, child)
			}
		}
	}
}
