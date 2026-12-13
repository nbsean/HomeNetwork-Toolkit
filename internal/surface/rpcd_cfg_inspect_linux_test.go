// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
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

func TestNetworkReviewDoesNotSaveDraftOrEchoDestination(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	doc := minimalIntent()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": doc})
	old := dirDigest(t, b.etc)
	doc["custom_rules"] = []any{map[string]any{"type": "DOMAIN", "value": "review.example.org", "target": "REJECT"}}
	reply := b.ok("network_review", map[string]any{"query": "review.example.org", "draft": doc})
	raw := js(t, reply)
	if strings.Contains(raw, "review.example.org") || !strings.Contains(raw, "REJECT") {
		t.Fatal("unexpected review")
	}
	for _, q := range []string{"https://example.org/path", "snapshot:../test", "bad domain", "::1%eth0"} {
		b.fail("network_review", js(t, map[string]any{"query": q}), codeInvalidParam)
	}
	if old != dirDigest(t, b.etc) {
		t.Fatal("draft changed persistent configuration")
	}
}

func TestReviewPair(t *testing.T) {
	a, b := reviewPair([]byte("a\n200\x1eb\n200\x1e"))
	if string(a) != "a" || string(b) != "b" {
		t.Fatal("framing")
	}
	a, b = reviewPair([]byte("a\n403\x1eb\n200\x1e"))
	if a != nil || string(b) != "b" {
		t.Fatal("status isolation")
	}
	for _, raw := range []string{"a\n200", "x\x1ea\n200\x1eb\n200\x1e"} {
		if a, b := reviewPair([]byte(raw)); a != nil || b != nil {
			t.Fatal("malformed framing")
		}
	}
}

func TestLayeredPreviewIsReadOnly(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	old := dirDigest(t, b.etc)
	r := map[string]any{"type": "DOMAIN", "value": "private.example.invalid", "priority": "normal", "target": "DIRECT"}
	plan := map[string]any{"inspect": true, "compare": true, "layered": true, "rules": []any{r}}
	args := map[string]any{"plan": plan}
	z := b.ok("service_rules", args)
	if z["dns_changed"] != true || z["moves"] == nil || strings.Contains(js(t, z), "private.example.invalid") {
		t.Fatal("unsafe or incomplete preview")
	}
	r["priority"] = "arbitrary"
	b.fail("service_rules", js(t, args), codeInvalidParam)
	r["priority"] = "force"
	r["late"] = true
	b.fail("service_rules", js(t, args), codeInvalidParam)
	if dirDigest(t, b.etc) != old {
		t.Fatal("preview wrote files")
	}
}

func TestDNSCheckBoundaries(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	for _, args := range []string{`{"query":"host.lan","dns_probe":true}`, `{"query":"192.0.2.1","dns_probe":true}`, `{"query":"example.org","draft":{},"dns_probe":true}`, `{"query":"host.invalid/path","dns_probe":true}`} {
		b.fail("network_review", args, codeInvalidParam)
	}
	for _, args := range []string{`{"group":"AI","confirm":false}`, `{"group":"DIRECT","confirm":true}`, `{"group":"AI","confirm":true,"id":"custom"}`} {
		b.fail("dns_reconnect", args, codeInvalidParam)
	}
}

func TestHeavyReviewBusy(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	old := dirDigest(t, b.etc)
	lock, err := platform.LockHeavy(b.etc)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	b.fail("network_review", `{"query":"example.org"}`, codeBusy)
	b.fail("service_rules", `{"plan":{"inspect":true,"rules":[]}}`, codeBusy)
	if dirDigest(t, b.etc) != old {
		t.Fatal("busy path wrote to disk")
	}
}
