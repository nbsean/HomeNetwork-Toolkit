// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

const gateURL = "https://www.gstatic.com/generate_204"

func probeSnapshot(at time.Time, delay int, url string) string {
	return fmt.Sprintf(`"extra":{%q:{"alive":%t,"history":[{"time":%q,"delay":%d}]}}`, url, delay > 0, at.UTC().Format(time.RFC3339Nano), delay)
}

func TestPreciseDelayEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, delay string
		alive       bool
		want        int
	}{
		{"missing", "", false, -1},
		{"null", "null", false, -1},
		{"zero", "0", false, 0},
		{"positive", "23", true, 23},
		{"negative", "-1", false, -1},
		{"limit", "65535", true, 65535},
		{"overflow", "65536", true, -1},
		{"zero-alive", "0", true, -1},
		{"positive-dead", "23", false, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			field := ""
			if tc.delay != "" {
				field = `,"delay":` + tc.delay
			}
			// A previous explicit failure must not fill a missing last value.
			history := fmt.Sprintf(`{"alive":%t,"history":[{"time":"1970-01-01T00:00:01Z","delay":0},{"time":"1970-01-01T00:00:02Z"%s}]}`, tc.alive, field)
			for _, legacy := range []bool{false, true} {
				raw := history
				if !legacy {
					raw = fmt.Sprintf(`{"alive":false,"history":[{"time":"1970-01-01T00:00:01Z","delay":0}],"extra":{%q:%s}}`, gateURL, history)
				}
				var sample recoverySample
				if err := json.Unmarshal([]byte(raw), &sample); err != nil {
					t.Fatal(err)
				}
				at, delay := sample.result(gateURL, legacy)
				if delay != tc.want || tc.want < 0 && !at.IsZero() || tc.want >= 0 && at.Unix() != 2 {
					t.Fatalf("legacy=%v: got (%v, %d), want delay %d", legacy, at, delay, tc.want)
				}
			}
		})
	}
}

// A common front can be identified without knowing which Smart member
// is carrying a flow. A node check needs a unique selection, and the
// independent front monitor accepts only single-member Smart pools.
func TestSmartLandingScope(t *testing.T) {
	for _, tc := range []struct {
		now, all, node string
		frontMonitor   bool
	}{
		{"Smart dynamic", `["X","Y"]`, "", false},
		{"Y", `["X","Y"]`, "Y", false},
		{"Smart dynamic", `["X"]`, "X", true},
	} {
		idx, _ := dependencyFixture()
		if tc.all == `["X"]` {
			idx.Members["pool"] = []string{"x"}
		}
		get := func(path string) []byte {
			if path != "/proxies/P" {
				t.Fatal(path)
			}
			return []byte(fmt.Sprintf(`{"type":"Smart","alive":true,"now":%q,"all":%s}`, tc.now, tc.all))
		}
		if front, ok := poolFront(&idx, "P", get); !ok || front != "front" {
			t.Fatal(tc, front)
		}
		var sample recoverySample
		if ok := sample.landing(&idx, "P", "", get); ok != (tc.node != "") || ok && sample.Now != tc.node {
			t.Fatal(tc, sample.Now)
		}
		var p proxyStats
		if ok, known := landingSelection(&idx, "front", "P", &p, get); !known || ok != tc.frontMonitor {
			t.Fatal(tc, ok, known)
		}
	}
}

// Reproduce a newer child sample with a failed parent. The overall
// history can describe a different URL from the one the fallback uses.
func TestPreciseLanding(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want int
	}{
		{"stale", 1}, {"standard", 1}, {"wrong-url", 0}, {"other-positive", 0}, {"not-failed", 0}, {"earlier", 0},
		{"fixed", 0}, {"wrong-parent", 0}, {"wrong-status", 0}, {"old", 0}, {"missing", 0}, {"before-first", 0}, {"exhausted", 0}, {"deferred", 0},
		{"replaced", 0}, {"pinned-after", 0}, {"ambiguous", 0}, {"rejected", 0}, {"no-evidence", 0}, {"server-failed", 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			idx, cfg := dependencyFixture()
			idx.Weak = tc.mode != "standard"
			now := time.Now().Unix()
			events := map[string]MediaEvent{"AI": {To: "REJECT"}, "HQ_IP": {To: "PROXY"}}
			b := MediaBudget{Due: now + 45, Tried: 4, Seen: now - 12}
			if tc.mode == "before-first" {
				b = MediaBudget{Due: now + 1}
			}
			if tc.mode == "exhausted" {
				b.Tried = 5
			}
			budgets := map[string]MediaBudget{"AI": b, "HQ_IP": b}
			calls, reads := 0, 0
			get := func(path string) []byte {
				switch path {
				case "/proxies/A", "/proxies/H":
					url, status := gateURL, "*"
					if tc.mode == "wrong-parent" {
						url = "https://wrong.invalid/"
					}
					if tc.mode == "wrong-status" {
						status = "403"
					}
					sel, order := "REJECT", `["REJECT","P"]`
					if path == "/proxies/H" {
						sel, order = "daily", `["P","daily"]`
					}
					if calls > 0 && tc.mode != "server-failed" {
						sel = "P"
					}
					return []byte(fmt.Sprintf(`{"type":"Fallback","all":%s,"now":%q,"alive":true,"testUrl":%q,"expectedStatus":%q}`, order, sel, url, status))
				case "/proxies/P":
					reads++
					sel, pin := "X", ""
					if tc.mode == "fixed" || tc.mode == "pinned-after" && reads > 1 {
						pin = "X"
					}
					if tc.mode == "replaced" && reads > 1 {
						sel = "Y"
					}
					if tc.mode == "ambiguous" {
						sel = "Smart dynamic"
					}
					at, ms := time.Unix(now-8, 0), 0
					if tc.mode == "not-failed" {
						ms = 42
					}
					if calls > 0 {
						at, ms = time.Now(), 33
						if tc.mode == "server-failed" {
							ms = 0
						}
					}
					alive := tc.mode == "stale" || tc.mode == "standard" || calls > 0
					return []byte(fmt.Sprintf(`{"type":"Smart","now":%q,"fixed":%q,"all":["X","Y"],"alive":%t,"history":[{"time":%q,"delay":0}],%s}`, sel, pin, alive, time.Unix(now-8, 0).UTC().Format(time.RFC3339), probeSnapshot(at, ms, gateURL)))
				case "/proxies/X":
					url, ms, at := gateURL, 23, time.Unix(now-2, 0)
					switch tc.mode {
					case "wrong-url":
						url = "https://unrelated.invalid/"
					case "other-positive":
						ms = 0
					case "earlier":
						at = time.Unix(now-9, 0)
					case "old":
						at = time.Unix(now-41, 0)
					case "missing":
						return nil
					case "no-evidence":
						return []byte(`{"alive":true,"extra":{}}`)
					}
					return []byte(fmt.Sprintf(`{"alive":true,"history":[{"time":%q,"delay":23}],%s}`, time.Unix(now-2, 0).UTC().Format(time.RFC3339), probeSnapshot(at, ms, url)))
				case "/proxies/front":
					if tc.mode == "rejected" {
						return []byte(`{"type":"Fallback","all":["REJECT","F"],"now":"REJECT"}`)
					}
					return []byte(`{"type":"Fallback","all":["REJECT","F"],"now":"F","alive":true}`)
				case compiler.RecoveryDelayPath("P"):
					calls++
					return []byte(`{"delay":33}`)
				case "/connections":
					return []byte(`{"connections":[]}`)
				}
				t.Fatal("unexpected call", path)
				return nil
			}
			tick := func(when int64) { ObserveMedia(idx, nil, tc.mode == "deferred", cfg, events, budgets, when, get, nil) }
			tick(now)
			if calls != tc.want || events["AI"].To != "REJECT" || events["HQ_IP"].To != "PROXY" {
				t.Fatal(calls, events, budgets)
			}
			if tc.want == 0 {
				if budgets["AI"] != b || budgets["HQ_IP"] != b {
					t.Fatal("charged ineligible work", budgets)
				}
				return
			}
			for _, key := range []string{"AI", "HQ_IP"} {
				if (events[key].Recheck == "checked") != (tc.mode != "server-failed") || budgets[key].Tried != 5 {
					t.Fatal("wrong shared result", key, budgets, events)
				}
			}
			tick(now + 1)
			if tc.mode != "server-failed" && (events["AI"].To != "pool:pool" || events["HQ_IP"].To != "pool:pool" || len(budgets) != 0) {
				t.Fatal("not recovered", events, budgets)
			}
			if calls != 1 {
				t.Fatal("duplicate probe")
			}
			raw, _ := json.Marshal(events)
			if strings.Contains(string(raw), "http") {
				t.Fatal("URL in snapshot")
			}
		})
	}
}

// Demand-driven probes must remain dormant on a healthy shared path.
// This uses a virtual clock and performs no network I/O.
func TestPreciseIdle(t *testing.T) {
	idx, cfg := dependencyFixture()
	ev, b := map[string]MediaEvent{}, map[string]MediaBudget{}
	reads := 0
	get := func(path string) []byte {
		reads++
		switch path {
		case "/proxies/A":
			return []byte(`{"type":"Fallback","now":"P","all":["REJECT","P"],"alive":true}`)
		case "/proxies/H":
			return []byte(`{"type":"Fallback","now":"P","all":["P","daily"],"alive":true}`)
		case "/connections":
			return []byte(`{"connections":[]}`)
		}
		t.Fatal("unexpected healthy probe", path)
		return nil
	}
	ObserveMedia(idx, nil, false, cfg, ev, b, 1, get, nil)
	reads = 0
	for i := int64(1); i <= 100; i++ {
		if ObserveMedia(idx, nil, false, cfg, ev, b, i*15, get, nil) {
			t.Fatal("steady state changed")
		}
	}
	if reads != 200 || len(b) != 0 {
		t.Fatal(reads, b)
	}
}

func TestPreciseResponse(t *testing.T) {
	for _, mode := range []string{"valid", "wrong-url", "stale", "future", "fixed", "different-delay", "no-evidence", "bad-status", "unreadable"} {
		t.Run(mode, func(t *testing.T) {
			got := recoveryCheck("P", func(path string) []byte {
				switch path {
				case compiler.RecoveryDelayPath("P"):
					return []byte(`{"delay":30}`)
				case "/proxies/P":
					url, at, delay := gateURL, time.Now(), 30
					fixed := ""
					switch mode {
					case "wrong-url":
						url = "https://example.invalid/"
					case "stale":
						at = at.Add(-time.Second)
					case "future":
						at = at.Add(time.Minute)
					case "fixed":
						fixed = "X"
					case "different-delay":
						delay = 31
					case "no-evidence":
						return []byte(`{"alive":true}`)
					case "bad-status":
						delay = 0
					case "unreadable":
						return nil
					}
					return []byte(fmt.Sprintf(`{"alive":true,"fixed":%q,%s}`, fixed, probeSnapshot(at, delay, url)))
				}
				t.Fatal(path)
				return nil
			})
			if (got == "checked") != (mode == "valid") {
				t.Fatal(got)
			}
		})
	}
}

func TestPrecisePeerPin(t *testing.T) {
	idx, cfg := dependencyFixture()
	events := map[string]MediaEvent{"AI": {To: "REJECT"}, "HQ_IP": {To: "PROXY"}}
	b := map[string]MediaBudget{"AI": {Due: 20}, "HQ_IP": {Due: 20}}
	peers, calls := 0, 0
	get := func(path string) []byte {
		switch path {
		case "/proxies/A":
			return []byte(`{"type":"Fallback","now":"REJECT","all":["REJECT","P"]}`)
		case "/proxies/H":
			peers++
			if peers == 1 {
				return []byte(`{"type":"Fallback","now":"daily","all":["P","daily"],"alive":true}`)
			}
			return []byte(`{"type":"Fallback","now":"daily","fixed":"daily","all":["P","daily"],"alive":true}`)
		case "/proxies/P":
			return []byte(`{"type":"Fallback","now":"X","all":["X","Y"],"alive":false}`)
		case "/proxies/front":
			return []byte(`{"type":"Fallback","now":"F","all":["REJECT","F"],"alive":true}`)
		case compiler.RecoveryDelayPath("P"):
			calls++
			return []byte("timeout")
		}
		t.Fatal(path)
		return nil
	}
	ObserveMedia(idx, nil, false, cfg, events, b, 20, get, nil)
	if calls != 1 || b["AI"].Tried != 1 || b["HQ_IP"].Tried != 0 {
		t.Fatal(calls, b)
	}
}
