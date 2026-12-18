// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

func TestNamedExitRecovery(t *testing.T) {
	idx, _ := dependencyFixture()
	idx.Targets = map[string]string{"A": "exit:music", "H": "exit:news", "daily": "PROXY", "YouTube": "YOUTUBE"}
	idx.FastExits = []string{"exit:music", "exit:news"}
	idx.FlowParents = map[string][]string{"A": {"REJECT", "P"}, "H": {"P", "daily"}}
	exits := map[string]any{
		"exit:music": map[string]any{"members": []any{"pool:pool"}, "fast_recovery": true, "fail_closed": true},
		"exit:news":  map[string]any{"members": []any{"pool:pool"}, "fast_recovery": true, "fail_closed": false},
		"youtube":    map[string]any{"members": []any{"pool:pool"}, "fail_closed": true},
	}
	events, budgets := map[string]MediaEvent{}, map[string]MediaBudget{}
	var probes []string
	primary, front := true, "REJECT"
	get := func(path string) []byte {
		switch path {
		case "/proxies/A", "/proxies/H", "/proxies/YouTube":
			sel, members := "REJECT", `["REJECT","P"]`
			if path == "/proxies/H" {
				sel, members = "daily", `["P","daily"]`
			}
			if primary {
				sel = "P"
			}
			return []byte(fmt.Sprintf(`{"type":"Fallback","alive":true,"now":%q,"all":%s}`, sel, members))
		case "/connections":
			return []byte(`{"connections":[]}`)
		case "/proxies/P":
			return []byte(fmt.Sprintf(`{"type":"Fallback","now":"X","all":["X","Y"],%s}`, probeSnapshot(time.Now(), 12, gateURL)))
		case "/proxies/front":
			return []byte(fmt.Sprintf(`{"type":"Fallback","all":["REJECT","F"],"now":%q,"alive":true}`, front))
		case "/proxies/F":
			return []byte("{" + probeSnapshot(time.Now(), 12, gateURL) + "}")
		case compiler.RecoveryDelayPath("F"):
			probes = append(probes, "F")
			front = "F"
		case compiler.RecoveryDelayPath("P"), compiler.MediaDelayPath("YouTube", "P", false):
			probes = append(probes, "P")
			primary = true
		default:
			t.Fatal("unexpected operation", path)
		}
		return []byte(`{"delay":12}`)
	}
	tick := func(now int64, deferProbe bool) {
		ObserveMedia(idx, nil, deferProbe, exits, events, budgets, now, get, func(string) bool {
			t.Fatal("unexpected close")
			return false
		})
	}
	for now := int64(0); now < 1500; now += 15 {
		tick(now, false)
	}
	primary = false
	tick(1500, false)
	tick(1505, false)
	tick(1506, true)
	if len(probes) != 0 || events["exit:music"].To != "REJECT" || events["exit:news"].To != "PROXY" {
		t.Fatal("unexpected probe or policy change", probes, events)
	}
	tick(1507, false)
	if !slices.Equal(probes, []string{"F"}) || budgets["exit:news"].Pending != 1 || budgets["YOUTUBE"].Tried != 0 {
		t.Fatal("expected one shared front repair", probes, budgets)
	}
	tick(1508, false)
	if events["exit:music"].To != "REJECT" || events["exit:news"].To != "PROXY" {
		t.Fatal("probe must not force a switch", events)
	}
	tick(1509, false)
	if !slices.Equal(probes, []string{"F", "P"}) || events["exit:music"].To != "pool:pool" || events["exit:news"].To != "pool:pool" || len(budgets) != 0 {
		t.Fatal("did not settle", probes, events, budgets)
	}
}

func TestNamedExitEvidence(t *testing.T) {
	for _, tc := range []string{"valid", "wrong-site", "inactive", "front-pinned", "changed-variant", "shared"} {
		t.Run(tc, func(t *testing.T) {
			idx, cfg := dependencyFixture()
			const k = "exit:music"
			idx.Targets["G"] = k
			idx.FlowParents = map[string][]string{"G": {"REJECT", "P"}}
			idx.FastExits = []string{k}
			notDue := MediaBudget{Tried: 4, Seen: 900, Due: 1030}
			b := map[string]MediaBudget{k: notDue}
			e := map[string]MediaEvent{k: {To: "REJECT"}}
			delete(cfg, "hq_ip")
			if tc == "shared" {
				b["AI"] = notDue
				e["AI"] = MediaEvent{To: "REJECT"}
			} else {
				delete(cfg, "ai")
			}
			cfg[k] = map[string]any{"members": []any{"pool:pool"}, "fast_recovery": true, "fail_closed": true}
			if tc == "changed-variant" {
				idx.Variants = map[string]map[string]string{"pool": {"x": "X2", "y": "Y"}}
			}
			checks := 0
			get := func(path string) []byte {
				switch path {
				case "/proxies/A", "/proxies/G":
					return []byte(`{"type":"Fallback","now":"REJECT","all":["REJECT","P"]}`)
				case "/proxies/P":
					at, delay := time.Unix(980, 0), 0
					if checks > 0 {
						at, delay = time.Now(), 15
					}
					return []byte(fmt.Sprintf(`{"type":"Fallback","now":"X","all":["X","Y"],%s}`, probeSnapshot(at, delay, gateURL)))
				case "/proxies/X":
					url := gateURL
					if tc == "wrong-site" {
						url = "https://wrong.invalid/"
					}
					return []byte("{" + probeSnapshot(time.Unix(990, 0), 23, url) + "}")
				case "/proxies/front":
					if tc == "front-pinned" {
						return []byte(`{"type":"Fallback","now":"F","all":["REJECT","F"],"fixed":"F","alive":true}`)
					}
					return []byte(`{"type":"Fallback","now":"F","all":["REJECT","F"],"alive":true}`)
				case compiler.RecoveryDelayPath("P"):
					checks++
					return []byte(`{"delay":15}`)
				}
				t.Fatal("unexpected request", path)
				return nil
			}
			ObserveMedia(idx, nil, tc == "inactive", cfg, e, b, 1000, get, nil)
			if tc == "valid" || tc == "shared" {
				if checks != 1 || e[k].Recheck != "checked" || b[k].Tried != 5 || tc == "shared" && b["AI"].Tried != 5 {
					t.Fatal(checks, e, b)
				}
			} else if checks != 0 || b[k] != notDue {
				t.Fatal("charged ineligible recovery", checks, b)
			}
		})
	}
}

func TestNamedExitSubscription(t *testing.T) {
	const key = "exit:games"
	for _, tc := range []string{"off", "not-enrolled", "wrong-order", "wrong-url", "pinned", "pin-during-check", "member-pin", "empty-region", "smart", "region"} {
		t.Run(tc, func(t *testing.T) {
			idx := compiler.ReviewIndex{
				Targets: map[string]string{"G": key, "daily": "PROXY"}, Subscriptions: map[string]string{"S": "sub:a:JP"},
				FastExits: []string{key}, FlowParents: map[string][]string{"G": {"S", "daily"}},
			}
			cfg := map[string]any{"members": []any{"sub:a:JP"}, "fast_recovery": tc != "off", "fail_closed": false}
			if tc == "not-enrolled" {
				idx.FastExits = nil
			}
			events, budgets := map[string]MediaEvent{}, map[string]MediaBudget{}
			checks, subReads := 0, 0
			get := func(path string) []byte {
				switch path {
				case "/proxies/G":
					if tc == "off" || tc == "not-enrolled" {
						t.Fatal("inactive exit read")
					}
					group := `{"type":"Fallback","now":"daily","all":["S","daily"],"alive":true}`
					switch {
					case tc == "wrong-order":
						group = strings.Replace(group, `"S","daily"`, `"daily","S"`, 1)
					case tc == "wrong-url":
						group = strings.Replace(group, "{", `{"testUrl":"https://wrong.invalid/",`, 1)
					case tc == "pinned" || tc == "pin-during-check" && subReads != 0:
						group = strings.Replace(group, "{", `{"fixed":"daily",`, 1)
					}
					return []byte(group)
				case "/proxies/S":
					subReads++
					switch tc {
					case "smart":
						return []byte(`{"type":"Smart","now":"Smart dynamic","all":["n"]}`)
					case "member-pin":
						return []byte(`{"type":"URLTest","now":"n","all":["n"],"fixed":"n"}`)
					case "empty-region":
						return []byte(`{"type":"URLTest","now":"REJECT","all":["REJECT"]}`)
					}
					return []byte(`{"type":"URLTest","now":"n","all":["n"]}`)
				case compiler.RecoveryDelayPath("S"):
					checks++
					return []byte("failed")
				default:
					t.Fatal(path)
					return nil
				}
			}
			for _, now := range []int64{1, 6, 7, 8, 13, 25, 49, 100} {
				ObserveMedia(idx, nil, false, map[string]any{key: cfg}, events, budgets, now, get, nil)
				if now < 7 && checks != 0 {
					t.Fatal("early check")
				}
			}
			if tc == "region" || tc == "smart" {
				if checks != 4 || budgets[key].Tried != 4 || events[key].To != "PROXY" {
					t.Fatal(checks, budgets, events)
				}
			} else if checks != 0 {
				t.Fatal("unauthorized probe", checks)
			}
			if ReleaseMediaPin(idx, key, cfg, get, nil) {
				t.Fatal("unexpected unpin")
			}
		})
	}
}
