package txn

import (
	"context"
	"strings"
	"testing"
)

// B2: a failed v4 apply logs the configured default egress between the
// rollback trigger and APPLY_FAILED_RESTORED; success and v3 log nothing.
func TestV4ApplyFailureAttribution(t *testing.T) {
	selfHosted := v4Doc(false)
	delete(selfHosted, "airports")
	n := selfHosted["self_nodes"].([]any)[0].(map[string]any)
	n["mode"], n["via"] = "direct", nil
	for _, c := range []struct {
		doc  map[string]any
		want string
	}{
		{v4Doc(false), "[homenet][WARN] 失败归因 默认出口（配置）: Proxies = 🛡️ 自建-main, ✈️ S-a\n"},
		{selfHosted, "[homenet][WARN] 失败归因 默认出口（配置）: Proxies = 🛡️ 自建-main（纯自建，无订阅）\n"},
	} {
		b := newV4Box(t)
		writeV4(t, b.etc, c.doc, 1)
		gen := b.sync(t)
		e, s := b.engine(false)
		e.GenerationID = gen
		if code := e.Apply(context.Background()); code != ExitRestored {
			t.Fatalf("want 2, got %d\n%s", code, s.text())
		}
		e.Close()
		out := s.text()
		i1, i2, i3 := strings.Index(out, "双路探活未通过"), strings.Index(out, c.want), strings.Index(out, "APPLY_FAILED_RESTORED")
		if !(i1 >= 0 && i1 < i2 && i2 < i3) {
			t.Fatalf("missing or out of order %q (%d %d %d) in\n%s", c.want, i1, i2, i3, out)
		}
	}
	b := newV4Box(t)
	writeV4(t, b.etc, v4Doc(false), 1)
	gen := b.sync(t)
	e, s := b.engine(true)
	e.GenerationID = gen
	if code := e.Apply(context.Background()); code != 0 || strings.Contains(s.text(), "失败归因") {
		t.Fatalf("success path: %d\n%s", code, s.text())
	}
	e.Close()
	v3 := newBox(t)
	e, s = v3.engine(false)
	if code := e.Apply(context.Background()); code != ExitRestored || strings.Contains(s.text(), "失败归因") {
		t.Fatalf("v3 path: %d\n%s", code, s.text())
	}
	e.Close()
}
