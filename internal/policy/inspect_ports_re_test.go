package policy

import (
	"regexp"
	"testing"
)

// The hoisted port-key patterns are byte-identical to the per-call
// patterns they replace (same keys, same order, mixed-port first).
func TestInspectPortKeyResMatchPerCallPatterns(t *testing.T) {
	keys := []string{"mixed-port", "port", "socks-port", "redir-port", "tproxy-port"}
	if len(inspectPortKeyRes) != len(keys) {
		t.Fatalf("%d patterns, want %d", len(inspectPortKeyRes), len(keys))
	}
	for i, k := range keys {
		if got, want := inspectPortKeyRes[i].String(), `^`+regexp.QuoteMeta(k)+`:\s*(\d+)`; got != want {
			t.Errorf("key %d: %q, want %q", i, got, want)
		}
	}
}
