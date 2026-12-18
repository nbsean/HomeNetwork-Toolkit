//go:build linux

package surface

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
)

// v2.3.0: a node removed on the VPS leaves the router too (intent first,
// then its credential), never while a landing pool still lists it.
func TestRemoveRouterNode(t *testing.T) {
	b := nzBox(t)
	writeCachedExport(t, b.etc, 7, nzExport(t, 7, nzNode("jp1"), nzNode("jp2")))
	b.ok("nezha_import", map[string]any{"vps_id": 7})
	t.Setenv("HOMENET_ETC", b.etc)
	for _, e := range b.env {
		if k, v, ok := strings.Cut(e, "="); ok && strings.HasPrefix(k, "HOMENET_") {
			t.Setenv(k, v)
		}
	}
	if got := removeRouterNode(7, "nope"); got != "not_imported" {
		t.Fatalf("unknown node: %s", got)
	}
	id1, id2 := nezha.NodeID(7, "jp1"), nezha.NodeID(7, "jp2")
	// put jp2 into a pool: kept and reported
	g := b.ok("intent_get", map[string]any{})
	doc, _ := g["intent"].(map[string]any)
	doc["self_pools"] = []any{map[string]any{"id": "main", "members": []any{}, "auto": map[string]any{}}, map[string]any{"id": "ai", "members": []any{id2}}}
	b.ok("intent_set", map[string]any{"base_revision": g["revision"], "intent": doc})
	if got := removeRouterNode(7, "jp1"); got != "in_pool" {
		t.Fatalf("automatic pool member: %s", got)
	}
	g = b.ok("intent_get", map[string]any{})
	doc = g["intent"].(map[string]any)
	doc["self_pools"] = []any{map[string]any{"id": "main", "members": []any{id2}}, map[string]any{"id": "ai", "members": []any{id2}}}
	b.ok("intent_set", map[string]any{"base_revision": g["revision"], "intent": doc})
	if got := removeRouterNode(7, "jp2"); got != "in_pool" {
		t.Fatalf("pool member: %s", got)
	}
	if got := removeRouterNode(7, "jp1"); got != "removed" {
		t.Fatalf("jp1: %s", got)
	}
	sec, _ := os.ReadFile(filepath.Join(b.etc, "secrets.yaml"))
	in, _ := os.ReadFile(filepath.Join(b.etc, "intent.json"))
	if strings.Contains(string(in), id1) || strings.Contains(string(sec), id1+":") || !strings.Contains(string(in), id2) {
		t.Fatal("jp1 not removed from intent + vault, or jp2 lost")
	}
}
