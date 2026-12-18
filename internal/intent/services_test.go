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
	catalogOnce.Do(loadCatalog)
	if len(serviceChildren) == 0 {
		t.Fatal("empty catalog")
	}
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

func TestBusinessTakeover(t *testing.T) {
	p := map[string]any{"profile": "standard", "business": true, "routes": map[string]any{"apple": "AI"}, "target": "AI", "parent": "apple", "pools": []any{}}
	r, ok := PlanServices(p)
	if !ok || r["take"].(map[string]string)["apple-cn"] != "AI" || r["take"].(map[string]string)["apple-update"] != "AI" {
		t.Fatal("hidden business exceptions")
	}
	delete(p, "business")
	r, ok = PlanServices(p)
	if !ok || r["take"].(map[string]string)["apple-cn"] != "" {
		t.Fatal("legacy takeover changed")
	}
}

func TestDisabledChildIsNotTakenOver(t *testing.T) {
	p := map[string]any{"profile": "standard", "routes": map[string]any{"google": "AI", "google-gemini": "HQ_IP"}, "target": "AI", "parent": "google", "pools": []any{}, "disabled": map[string]any{"google-gemini": true}}
	r, ok := PlanServices(p)
	if !ok || r["take"].(map[string]string)["google-gemini"] != "" {
		t.Fatal("disabled child should stay off")
	}
}
