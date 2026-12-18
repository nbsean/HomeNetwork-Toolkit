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

func flowJSON(id, group string, up, down int) string {
	return fmt.Sprintf(`{"id":%q,"start":"1970-01-01T00:00:32Z","metadata":{"type":"HTTPS","network":"tcp","host":"private.invalid"},"chains":["X","P",%q],"upload":%d,"download":%d}`, id, group, up, down)
}

func TestFlowEvidence(t *testing.T) {
	for _, tc := range []struct {
		mode, signal string
		probes       int
	}{
		{"rotating", "stalled", 1}, {"rotating-good", "stalled", 0}, {"rotating-old", "", 0},
		{"stall", "checked", 1}, {"weak", "checked", 1}, {"two", "checked", 1}, {"shared", "", 1},
		{"no-failure", "stalled", 0}, {"old-failure", "stalled", 0}, {"wrong-url", "stalled", 0}, {"pool-newer", "stalled", 0},
		{"bad-reply", "unconfirmed", 1}, {"timeout", "timeout", 1}, {"failed", "failed", 1},
		{"idle", "", 0}, {"bulk", "", 0}, {"receiving", "", 0}, {"single", "", 0}, {"reset", "", 0}, {"new-id", "", 0},
		{"new-start", "", 0}, {"one-write", "", 0}, {"old-flow", "", 0}, {"moved", "", 0}, {"pin", "", 0},
		{"peer-pin", "", 0}, {"front-pin", "", 0}, {"front-reject", "", 0}, {"pool-pin", "", 0}, {"disabled", "", 0},
		{"defer", "", 0}, {"pressure", "", 0}, {"drop", "", 0}, {"inner", "", 0}, {"udp", "", 0}, {"foreign", "", 0},
		{"large", "", 0}, {"incomplete", "", 0}, {"fast-front", "", 0}, {"smart", "", 0}, {"reorder", "", 0}, {"rollback", "", 0},
		{"missed", "", 0}, {"replay", "stalled", 0}, {"duplicate-id", "", 0}, {"foreign-front", "", 0},
		{"peer-switch", "checked", 1}, {"shared-switch", "checked", 1}, {"peer-gap", "", 0},
		{"peer-idle", "", 0}, {"peer-pressure", "", 0}, {"peer-large", "", 0},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			idx, cfg := dependencyFixture()
			idx.Weak = tc.mode == "weak"
			switching := strings.HasPrefix(tc.mode, "peer-") && tc.mode != "peer-pin" || tc.mode == "shared-switch"
			peer, ref := "P", "pool"
			if switching && tc.mode != "shared-switch" {
				peer, ref = "other", "other"
				idx.Pools[peer] = ref
				idx.Members[ref] = []string{"y"}
				cfg["hq_ip"].(map[string]any)["pools"] = []any{ref}
			}
			if tc.mode != "shared" && !switching {
				delete(cfg, "hq_ip")
			}
			if tc.mode == "disabled" {
				delete(cfg, "ai")
			}
			if tc.mode == "fast-front" {
				idx.FastFronts = idx.RecoveryFronts
			}
			if tc.mode == "foreign-front" {
				idx.Nodes["X~other"] = "x"
				if dnsMember(&idx, []string{"X~other", "P", "A"}) != "" {
					t.Fatal("reused DNS confirmation from a different first hop")
				}
			}
			events := map[string]MediaEvent{"AI": {To: "pool:pool", At: 20}, "HQ_IP": {To: "pool:" + ref, At: 20}}
			if tc.mode == "old-flow" {
				events["AI"] = MediaEvent{To: "pool:pool", At: 33}
			}
			budget := map[string]MediaBudget{}
			permit := tc.mode != "pressure"
			watch := FlowWatch{Ready: func() bool { return permit }}
			var now int64
			var tick, probes, snapshots, checks int
			var closeOne func(string) bool
			if switching {
				closeOne = func(string) bool { t.Fatal("business connection closed"); return false }
			}
			read := func(path string) []byte {
				switch path {
				case "/proxies/A", "/proxies/H":
					all, selected := `["REJECT","P"]`, "P"
					if path == "/proxies/H" {
						selected, all = peer, `["`+peer+`","daily"]`
						if switching && tick == 1 {
							selected = "daily"
						}
					}
					pin := ""
					if tc.mode == "pin" || tc.mode == "peer-pin" && tick == 2 && snapshots == 3 {
						pin = "P"
					}
					if tc.mode == "drop" && tick == 2 && snapshots == 3 {
						permit = false
					}
					return []byte(fmt.Sprintf(`{"type":"Fallback","now":%q,"alive":true,"fixed":%q,"all":%s}`, selected, pin, all))
				case "front-burst", "/connections":
					if (path == "/connections") != (switching && tick > 0) {
						t.Fatal("unexpected second or unscoped read", path)
					}
					snapshots++
					up, down := 64*(tick+1), 32768
					switch tc.mode {
					case "idle", "peer-idle":
						up = 64
					case "bulk":
						up *= 1024
					case "receiving":
						down += tick
					case "single", "two", "duplicate-id", "rotating", "rotating-good", "rotating-old":
						down = 0
					case "reset":
						if tick == 2 {
							up = 1
						}
					case "one-write":
						if tick > 0 {
							up = 128
						}
					case "large":
						return make([]byte, (32<<10)+1)
					}
					x := flowJSON("private-id", "A", up, down)
					if tc.mode == "peer-large" && tick == 1 {
						x += strings.Repeat(" ", 32<<10)
					}
					switch tc.mode {
					case "duplicate-id":
						x += "," + x
					case "foreign-front":
						x = strings.Replace(x, `"X"`, `"X~other"`, 1)
					case "missed", "peer-gap":
						if tick == 1 {
							return nil
						}
					case "rotating", "rotating-good", "rotating-old":
						x = flowJSON(fmt.Sprint("s", tick), "A", 120, 0) + "," + flowJSON(fmt.Sprint("t", tick), "A", 64, 0)
						if tc.mode != "rotating-old" {
							x = strings.ReplaceAll(x, "1970-01-01T00:00:32Z", time.Unix(now-1, 0).UTC().Format(time.RFC3339))
						}
					case "two":
						x += "," + flowJSON("second", "A", 32, 0)
					case "shared":
						x += "," + flowJSON("second", "H", up, down)
					case "udp":
						x = strings.ReplaceAll(x, "tcp", "udp")
					case "inner":
						x = strings.ReplaceAll(x, "HTTPS", "Inner")
					case "incomplete":
						x = strings.ReplaceAll(x, "download", "missing")
					case "foreign":
						x = strings.ReplaceAll(x, `"A"`, `"H"`)
					case "new-id":
						x = strings.ReplaceAll(x, "private-id", fmt.Sprint(tick))
					case "new-start":
						x = strings.ReplaceAll(x, "00:00:32", fmt.Sprintf("00:00:%02d", 32+tick))
					}
					return []byte(`{"connections":[` + x + `]}`)
				case "/proxies/P":
					checks++
					sel, pin, all := "X", "", `["X","Y"]`
					if tc.mode == "pool-pin" {
						pin = "X"
					}
					if tc.mode == "moved" {
						sel = "Y"
					}
					if tc.mode == "smart" {
						sel = "Smart dynamic"
					}
					if tc.mode == "reorder" {
						all = `["Y","X"]`
					}
					at := time.Unix(65, 0)
					if tc.mode == "pool-newer" {
						at = time.Unix(now, 0)
					}
					if probes > 0 {
						at = time.Now()
					}
					return []byte(fmt.Sprintf(`{"type":"Smart","fixed":%q,"alive":true,"now":%q,"all":%s,%s}`, pin, sel, all, probeSnapshot(at, 12, gateURL)))
				case "/proxies/X":
					at, url, ms := now-1, gateURL, 0
					if tc.mode == "wrong-url" {
						url = "https://other.invalid"
					}
					if tc.mode == "old-failure" {
						at = 99
					}
					if tc.mode == "no-failure" || tc.mode == "rotating-good" || tc.mode == "replay" {
						ms = 23
					}
					return []byte("{" + probeSnapshot(time.Unix(at, 0), ms, url) + "}")
				case "/proxies/front":
					pin, sel := "", "F"
					if tc.mode == "front-pin" {
						pin = "F"
					}
					if tc.mode == "front-reject" {
						sel = "REJECT"
					}
					return []byte(fmt.Sprintf(`{"type":"Fallback","fixed":%q,"now":%q,"all":["REJECT","F"],"alive":true}`, pin, sel))
				case compiler.RecoveryDelayPath("P"):
					if !permit || now < 115 || tc.mode != "two" && tc.mode != "rotating" && now < 130 {
						t.Fatal("unauthorized probe", now)
					}
					probes++
					switch tc.mode {
					case "failed":
						return []byte("failed")
					case "timeout":
						return []byte("timeout")
					case "bad-reply":
						return []byte(`{"delay":100}`)
					}
					return []byte(`{"delay":12}`)
				}
				t.Fatal(path)
				return nil
			}
			for tick = 0; tick < 3; tick++ {
				if tc.mode == "peer-pressure" {
					permit = tick != 1
				}
				now = 100 + 15*int64(tick)
				if tc.mode == "rollback" && tick == 2 {
					now = 80
				}
				ObserveMedia(idx, &watch, tc.mode == "defer", cfg, events, budget, now, read, closeOne)
			}
			if tc.mode == "rotating" && (watch.IncidentAt != 115 || watch.Incident != "checked") {
				t.Fatal("lost evidence after retry", watch)
			}
			if probes != tc.probes || snapshots > 3 || switching && snapshots != 3 || len(budget) != 0 || events["AI"].To != "pool:pool" {
				t.Fatal(probes, snapshots, events, budget)
			}
			if tc.mode == "replay" {
				tick--
				ObserveMedia(idx, &watch, false, cfg, events, budget, now, read, nil)
			}
			if (tc.mode == "replay" && checks != 1 || tc.mode == "foreign-front" && checks != 0) || probes != tc.probes {
				t.Fatal("redundant validation", checks, probes)
			}
			if x := watch.Paths["AI"].Signal; tc.mode != "shared" && x != tc.signal {
				t.Fatal("signal", x, watch)
			}
			if (tc.mode == "disabled" || tc.mode == "defer" || tc.mode == "pressure") && snapshots != 0 {
				t.Fatal("unnecessary read")
			}
			if tc.mode == "stall" {
				for ; tick < 15; tick++ {
					now += 15
					ObserveMedia(idx, &watch, false, cfg, events, budget, now, read, nil)
				}
				if probes != 1 {
					t.Fatal("kept testing the same blocked connection")
				}
			}
			raw, _ := json.Marshal(watch)
			if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "http") {
				t.Fatal("sensitive sample")
			}
		})
	}
}

func TestFlowResume(t *testing.T) {
	s := FlowSample{Tag: 1, Upload: 42, Download: 15, At: 100}
	next := func(t int64, u, d uint64) string {
		s = FlowSample{Tag: 1, Upload: u, Download: d, At: t}.observe(s)
		return s.Signal
	}
	if next(101, 43, 15) != "" || next(110, 44, 15) != "" || next(118, 46, 15) != "stalled" || next(119, 46, 16) != "" || next(140, 46, 16) != "" {
		t.Fatal("lost progress", s)
	}
}

func TestFlowManualChoice(t *testing.T) {
	idx, _ := dependencyFixture()
	h := ReviewHealth(idx, []byte(`{"proxies":{"A":{"type":"Fallback","now":"P","fixed":"P","all":["REJECT","P"]},"H":{"type":"Fallback","now":"daily","fixed":"private","all":["P","daily"]}}}`))
	pins := h["pins"].(map[string]string)
	if pins["AI"] != "fixed" || pins["HQ_IP"] != "stale" {
		t.Fatal("missing fixed state")
	}
	data, _ := json.Marshal(h)
	if strings.Contains(string(data), "private") {
		t.Fatal("exposed a user selection")
	}
}

func TestFlowQuietCost(t *testing.T) {
	idx, cfg := dependencyFixture()
	ev := map[string]MediaEvent{"AI": {To: "pool:pool"}, "HQ_IP": {To: "pool:pool"}}
	b := map[string]MediaBudget{}
	w := FlowWatch{Ready: func() bool { return true }}
	var local, snapshots int
	get := func(path string) []byte {
		switch path {
		case "/proxies/A":
			local++
			return []byte(`{"type":"Fallback","now":"P","all":["REJECT","P"],"alive":true}`)
		case "/proxies/H":
			local++
			return []byte(`{"type":"Fallback","now":"P","all":["P","daily"],"alive":true}`)
		case "front-burst":
			snapshots++
			return []byte(`{"connections":[]}`)
		}
		t.Fatal("idle network or unexpected request", path)
		return nil
	}
	for i := int64(1); i <= 100; i++ {
		if ObserveMedia(idx, &w, false, cfg, ev, b, 15*i, get, nil) {
			t.Fatal("unnecessary snapshot write")
		}
	}
	if local != 200 || snapshots != 100 || len(w.Paths) != 0 || w.Cooldown != 0 || len(b) != 0 {
		t.Fatal(local, snapshots, w, b)
	}
}

// Use synthetic controller names. No service ID, host or rule-provider
// name is needed to follow a later rule to the same compiled landing.
func TestFlowRoutes(t *testing.T) {
	for _, tc := range []struct {
		name, owner, via, want string
	}{
		{"daily", "AI", "daily", "pool:pool"},
		{"low-cost", "HQ_IP", "cost", "pool:pool"},
		{"new-exit", "AI", "future", "pool:pool"},
		{"direct-pool", "AI", "", "pool:pool"},
		{"youtube", "YOUTUBE", "A", "YOUTUBE"},
		{"netflix", "NETFLIX", "A", "NETFLIX"},
		{"stream", "STREAM", "A", "STREAM"},
		{"media-only-shared", "STREAM", "future", "pool:pool"},
		{"named", "exit:music", "A", "exit:music"},
		{"media-site-mismatch", "YOUTUBE", "A", ""},
		{"bypassed", "AI", "unknown", ""},
		{"foreign-pool", "AI", "daily", ""},
		{"backup", "AI", "secondary", ""},
		{"nested", "AI", "daily", ""},
		{"parent-changed", "AI", "daily", ""},
		{"parent-pin", "AI", "future", ""},
		{"parent-reject", "AI", "future", ""},
		{"parent-moved", "AI", "daily", ""},
		{"parent-reordered", "AI", "daily", ""},
		{"owner-pin", "AI", "daily", ""},
		{"owner-disabled", "AI", "daily", ""},
		{"cross-path", "AI", "daily", ""},
		{"site-history", "NETFLIX", "A", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx, _ := dependencyFixture()
			idx.Targets = map[string]string{"A": tc.owner, "daily": "PROXY", "cost": "LOW_COST", "future": "exit:later"}
			idx.FlowParents = map[string][]string{"daily": {"P", "sub"}, "cost": {"P", "daily"}, "future": {"REJECT", "P"}, "secondary": {"sub", "P"}}
			cfg := map[string]any{"fast_recovery": true, "pools": []any{"pool"}}
			if MediaTarget(tc.owner) {
				cfg = map[string]any{"members": []any{"pool:pool"}, "fail_closed": true}
			}
			if tc.name == "named" {
				idx.FastExits = []string{tc.owner}
				idx.FlowParents["A"] = []string{"REJECT", "P"}
				cfg = map[string]any{"members": []any{"pool:pool"}, "fail_closed": true, "fast_recovery": true}
			}
			if tc.name == "owner-disabled" {
				cfg["fast_recovery"] = false
			}
			exits := map[string]any{strings.ToLower(tc.owner): cfg}
			events := map[string]MediaEvent{tc.owner: {To: "pool:pool", At: 20}}
			w := FlowWatch{Ready: func() bool { return true }}
			b := map[string]MediaBudget{}
			var now int64
			checks, reads := 0, 0
			get := func(p string) []byte {
				switch p {
				case "/proxies/A":
					if tc.name == "media-site-mismatch" {
						return []byte(`{"type":"Fallback","now":"P","alive":true,"all":["REJECT","P"],"testUrl":"https://other.invalid/"}`)
					}
					if tc.name == "owner-pin" && reads == 3 {
						return []byte(`{"type":"Fallback","now":"P","alive":true,"all":["REJECT","P"],"fixed":"P"}`)
					}
					return []byte(`{"type":"Fallback","now":"P","alive":true,"all":["REJECT","P"]}`)
				case "front-burst":
					reads++
					via := tc.via
					if tc.name == "parent-changed" && reads == 3 {
						via = "cost"
					}
					x := flowJSON("abc", via, reads*55, 1000)
					switch tc.name {
					case "direct-pool":
						x = strings.Replace(x, `"P",""`, `"P"`, 1)
					case "nested":
						x = strings.Replace(x, `"daily"`, `"daily","extra"`, 1)
					case "foreign-pool":
						x = strings.Replace(x, `"P"`, `"other"`, 1)
					case "cross-path":
						x = flowJSON("one", "cost", 42, 0) + "," + flowJSON("two", "daily", 42, 0)
					}
					return []byte(`{"connections":[` + x + `]}`)
				case "/proxies/daily", "/proxies/cost", "/proxies/future":
					if reads != 3 {
						t.Fatal("eager parent lookup")
					}
					pin, sel, order := "", "P", idx.FlowParents[tc.via]
					switch tc.name {
					case "parent-pin":
						pin = "P"
					case "parent-reject":
						sel = "REJECT"
					case "parent-moved":
						sel = "sub"
					case "parent-reordered":
						order = []string{"sub", "P"}
					}
					j, _ := json.Marshal(order)
					return []byte(fmt.Sprintf(`{"type":"Fallback","fixed":%q,"now":%q,"alive":true,"all":%s}`, pin, sel, j))
				case "/proxies/P":
					at := time.Unix(65, 0)
					if checks > 0 {
						at = time.Now()
					}
					url := gateURL
					if tc.name == "site-history" {
						url = "https://service.invalid"
					}
					return []byte(fmt.Sprintf(`{"type":"Fallback","alive":true,"now":"X","all":["X","Y"],%s}`, probeSnapshot(at, 10, url)))
				case "/proxies/X":
					return []byte("{" + probeSnapshot(time.Unix(now-1, 0), 0, gateURL) + "}")
				case "/proxies/front":
					return []byte(`{"type":"Fallback","now":"F","alive":true,"all":["REJECT","F"]}`)
				case compiler.RecoveryDelayPath("P"):
					checks++
					return []byte(`{"delay":10}`)
				}
				t.Fatal("unexpected request", p)
				return nil
			}
			for now = 100; now <= 130; now += 15 {
				ObserveMedia(idx, &w, false, exits, events, b, now, get, nil)
			}
			if tc.want != "" {
				if checks != 1 || w.Paths[tc.want].Signal != "checked" || len(w.Paths) != 1 || reads != 3 {
					t.Fatal(checks, w, reads)
				}
			} else if checks != 0 {
				t.Fatal("unauthorized", tc.name)
			}
			if len(events) != 1 || events[tc.owner].To != "pool:pool" || len(b) != 0 || reads > 3 {
				t.Fatal("changed policy", events, b, reads)
			}
		})
	}
}

func TestServicePathSocket(t *testing.T) {
	idx, _ := dependencyFixture()
	idx.Fronts = map[string]string{"X": "private"}
	idx.Paths = map[string]map[string]string{"private": {"private": "front:f"}}
	now := time.Now()
	b := fmt.Sprintf(`{"connections":[{"metadata":{"network":"tcp","host":"example.org","sourceIP":"127.0.0.1","sourcePort":"2222"},"start":%q,"chains":["X","P","A"]}]}`, now.UTC().Format(time.RFC3339Nano))
	lookup := func(raw string, at time.Time) map[string]string {
		return ServicePath(&idx, []byte(raw), at, "example.org", "127.0.0.1", "2222")
	}
	if m := lookup(b, now); m["target"] != "AI" || m["pool"] != "pool" || m["front"] != "front:f" {
		t.Fatal(m)
	}
	for _, s := range []string{strings.Replace(b, "2222", "2223", 1), strings.Replace(b, "tcp", "udp", 1), strings.Replace(b, "example.org", "example.net", 1), strings.Replace(b, "127.0.0.1", "127.0.0.2", 1), b + strings.Repeat(" ", 32<<10)} {
		if lookup(s, now) != nil {
			t.Fatal("unrelated request")
		}
	}
	if lookup(b, now.Add(time.Second)) != nil {
		t.Fatal("old connection")
	}
}
