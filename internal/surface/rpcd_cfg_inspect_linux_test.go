// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"strings"
	"testing"
)

func TestInspectionRPC(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	old := dirDigest(t, b.etc)
	x := map[string]any{"type": "DOMAIN", "value": "private.example.invalid", "target": "DIRECT"}
	p := map[string]any{"inspect": true, "rules": []any{x, x}, "profile": "standard", "routes": map[string]any{}}
	args := map[string]any{"plan": p}
	z := b.ok("service_rules", args)
	if strings.Contains(js(t, z), "private.example") || !strings.Contains(js(t, z), "duplicate") {
		t.Fatal("bad report")
	}
	p["remove"] = []int{2}
	z = b.ok("service_rules", args)
	if z["dns_changed"] != false || z["remaining"] == nil {
		t.Fatal("bad preview")
	}
	p["remove"] = []int{3}
	b.fail("service_rules", js(t, args), codeInvalidParam)
	if old != dirDigest(t, b.etc) {
		t.Fatal("inspection wrote files")
	}
}
