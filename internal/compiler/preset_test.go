package compiler

import (
	"strings"
	"testing"
)

// B4 general.network_preset: "standard" (and absent) is byte-identical to
// the pre-B4 output; "weak" floors every interval at 600 and sets url-test
// tolerance 100, nothing else.
func TestNetworkPresetWeakFloorAndTolerance(t *testing.T) {
	base := string(mustCompile(t, mustV4(t, fixtureDoc())).text)
	std := fixtureDoc()
	std["general"].(map[string]any)["network_preset"] = "standard"
	if got := string(mustCompile(t, mustV4(t, std)).text); got != base {
		t.Fatal("standard preset changed the output")
	}
	for _, health := range []int{300, 900} {
		doc := fixtureDoc()
		doc["general"].(map[string]any)["health_interval_s"] = health
		doc["general"].(map[string]any)["network_preset"] = "weak"
		text := string(mustCompile(t, mustV4(t, doc)).text)
		eff := max(health, 600)
		urlTest := 0
		for _, b := range groupBlocks(t, text) {
			if strings.Contains(b, "\n    type: select\n") {
				continue
			}
			name, _, _ := strings.Cut(b, "\n")
			if !strings.Contains(b, "\n    interval: "+itoa(staggered(eff, strings.Trim(name, `"`)))+"\n") {
				t.Fatalf("%d: group %s interval", health, name)
			}
			if strings.Contains(b, "\n    type: url-test\n") {
				urlTest++
				if !strings.Contains(b, "\n    tolerance: 100\n") {
					t.Fatalf("%d: url-test tolerance: %s", health, b)
				}
			}
		}
		for _, b := range providerBlocks(t, text) {
			if !strings.Contains(b, "\n      interval: "+itoa(eff)+"\n") {
				t.Fatalf("%d: provider interval: %s", health, b)
			}
		}
		if strings.Contains(text, "tolerance: 50\n") || (urlTest == 0 && strings.Contains(base, "type: url-test")) {
			t.Fatalf("%d: tolerance 50 left or no url-test group", health)
		}
	}
}
