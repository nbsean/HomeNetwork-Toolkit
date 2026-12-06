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
	// accepted models callTaskStart: check, and stamp only once accepted.
	accepted := func(p map[string]string, at time.Time) int {
		left := probeCooldown(p, cache, at)
		if left == 0 {
			probeCooldownStamp(p, cache, at)
		}
		return left
	}
	for i := 0; i < 3; i++ {
		if accepted(map[string]string{}, t0) != 0 {
			t.Fatal("v1 call rate-limited")
		}
	}
	if ents, _ := os.ReadDir(filepath.Dir(cache)); len(ents) != 0 {
		t.Fatal("v1 call wrote a cooldown stamp")
	}
	// B1 (c): the check alone (e.g. followed by E_BUSY) never stamps.
	for i := 0; i < 3; i++ {
		if probeCooldown(v2, cache, t0) != 0 {
			t.Fatal("an unaccepted call consumed the cooldown")
		}
	}
	if accepted(v2, t0) != 0 {
		t.Fatal("first v2 call refused")
	}
	if left := accepted(v2, t0.Add(15*time.Second)); left != 45 {
		t.Fatalf("retry_after_s %d", left)
	}
	// B1 (c): one timer per scope; groups and all are independent of active.
	if accepted(map[string]string{"groups": "Proxies"}, t0.Add(20*time.Second)) != 0 ||
		accepted(map[string]string{"scope": "all"}, t0.Add(30*time.Second)) != 0 {
		t.Fatal("another scope's timer blocked the call")
	}
	if left := accepted(map[string]string{"scope": "active", "groups": "Proxies"}, t0.Add(59*time.Second)); left != 21 {
		t.Fatalf("groups timer retry_after_s %d", left)
	}
	if left := accepted(map[string]string{"scope": "all"}, t0.Add(59*time.Second)); left != 31 {
		t.Fatalf("all timer retry_after_s %d", left)
	}
	if left := accepted(v2, t0.Add(59*time.Second)); left != 1 {
		t.Fatalf("active timer retry_after_s %d", left)
	}
	if accepted(v2, t0.Add(60*time.Second)) != 0 || accepted(v2, t0.Add(61*time.Second)) != 59 {
		t.Fatal("window")
	}
	for _, k := range []string{"active", "all", "groups"} {
		if fi, err := os.Stat(filepath.Join(filepath.Dir(cache), "probe-cooldown-"+k)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("stamp %s %v", k, err)
		}
	}
	if accepted(v2, t0) != 0 { // clock moved back: a stamp in the future is replaced
		t.Fatal("future stamp")
	}
}

// B1 carry-over (d): groups may also be a JSON array (joined to the comma
// form, still <= 4 names, same character rules), and with a v4 generation
// manifest every name must be a known proxy group (E_VALIDATION path
// groups); without one the v2 format-only check stays.
func TestProbeGroupsArrayAndKnownNames(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
		ok   bool
	}{
		{[]any{"Proxies"}, "Proxies", true}, {[]any{"a", "b c"}, "a,b c", true},
		{[]any{}, "", false}, {[]any{"a,b"}, "", false}, {[]any{"a", 1.0}, "", false}, {"x", "", false},
	} {
		if s, ok := probeGroupsArray(c.in); s != c.want || ok != c.ok {
			t.Fatalf("%v: %q %v", c.in, s, ok)
		}
	}
	five, _ := probeGroupsArray([]any{"a", "b", "c", "d", "e"})
	if probeScopeOK(map[string]string{"groups": five}) {
		t.Fatal("array of 5 accepted")
	}
	names := map[string]bool{"Proxies": true, "🤖 AI专用": true}
	for _, c := range []struct {
		g       string
		known   bool
		unknown bool
	}{
		{"Proxies", true, false}, {"Proxies,🤖 AI专用", true, false}, {"Proxies,Nope", true, true},
		{"Nope", false, false},
	} {
		if got := probeGroupsUnknown(map[string]string{"groups": c.g}, names, c.known); got != c.unknown {
			t.Fatalf("%q known=%v: %v", c.g, c.known, got)
		}
	}
	if probeGroupsUnknown(map[string]string{"scope": "active"}, names, true) {
		t.Fatal("scope without groups")
	}
}
