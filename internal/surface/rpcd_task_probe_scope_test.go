package surface

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// B4 item 5: scope/groups whitelist and the 60 s server-side cooldown
// (injectable clock), v1 calls exempt.
func TestProbeScopeAndCooldown(t *testing.T) {
	for _, p := range []map[string]string{{}, {"scope": "all"}, {"scope": "active"}, {"groups": "Proxies"},
		{"scope": "active", "groups": "a,b,c,d"}} {
		if !probeScopeOK(p) {
			t.Fatalf("%v refused", p)
		}
	}
	for _, p := range []map[string]string{{"scope": "ALL"}, {"scope": ""}, {"groups": ""}, {"groups": "a,,b"},
		{"groups": "a,b,c,d,e"}, {"scope": "all", "groups": "a"}, {"groups": "a/b"}} {
		if probeScopeOK(p) {
			t.Fatalf("%v accepted", p)
		}
	}
	if g := probeGroups(map[string]string{}); g != nil {
		t.Fatal("v1 call must keep the v1 probe")
	}
	if g := probeGroups(map[string]string{"scope": "active"}); len(g) != 3 || g[0] != "Proxies" {
		t.Fatalf("%v", g)
	}
	cache := filepath.Join(t.TempDir(), "homenet", "envcheck.json")
	t0 := time.Unix(1_800_000_000, 0)
	v2 := map[string]string{"scope": "active"}
	for i := 0; i < 3; i++ {
		if probeCooldown(map[string]string{}, cache, t0) != 0 {
			t.Fatal("v1 call rate-limited")
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(cache), "probe-cooldown")); !os.IsNotExist(err) {
		t.Fatal("v1 call wrote the cooldown stamp")
	}
	if probeCooldown(v2, cache, t0) != 0 {
		t.Fatal("first v2 call refused")
	}
	if left := probeCooldown(v2, cache, t0.Add(15*time.Second)); left != 45 {
		t.Fatalf("retry_after_s %d", left)
	}
	if left := probeCooldown(map[string]string{"groups": "Proxies"}, cache, t0.Add(59*time.Second)); left != 1 {
		t.Fatalf("retry_after_s %d", left)
	}
	if probeCooldown(v2, cache, t0.Add(60*time.Second)) != 0 || probeCooldown(v2, cache, t0.Add(61*time.Second)) != 1*59 {
		t.Fatal("window")
	}
	if fi, err := os.Stat(filepath.Join(filepath.Dir(cache), "probe-cooldown")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("stamp %v", err)
	}
	if probeCooldown(v2, cache, t0) != 0 { // clock moved back: stamp in the future is replaced
		t.Fatal("future stamp")
	}
}
