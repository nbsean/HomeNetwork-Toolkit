// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

func dependencyFixture() (compiler.ReviewIndex, map[string]any) {
	return compiler.ReviewIndex{
			Weak: true, Targets: map[string]string{"A": "AI", "H": "HQ_IP", "daily": "PROXY"},
			Pools: map[string]string{"P": "pool"}, Members: map[string][]string{"pool": {"x", "y"}},
			Nodes:          map[string]string{"X": "x", "Y": "y", "F": "f"},
			Fronts:         map[string]string{"X": "front", "Y": "front"},
			RecoveryFronts: map[string][]string{"front": {"REJECT", "F"}},
		}, map[string]any{
			"ai":    map[string]any{"fast_recovery": true, "pools": []any{"pool"}},
			"hq_ip": map[string]any{"fast_recovery": true, "pools": []any{"pool"}, "fail_closed": false, "fallback": "PROXY"},
		}
}

func TestRecoveryFrontSharedBudget(t *testing.T) {
	idx, exits := dependencyFixture()
	events, budgets := map[string]MediaEvent{}, map[string]MediaBudget{}
	front, pool, down := "REJECT", "REJECT", false
	var calls []string
	get := func(path string) []byte {
		switch path {
		case "/proxies/A", "/proxies/H":
			all, sel := `["REJECT","P"]`, "P"
			if down {
				sel = pool
			}
			if path == "/proxies/H" {
				all = `["P","daily"]`
				if sel == "REJECT" {
					sel = "daily"
				}
			}
			return []byte(fmt.Sprintf(`{"type":"Fallback","now":%q,"alive":true,"all":%s}`, sel, all))
		case "/connections":
			return []byte(`{"connections":[]}`)
		case "/proxies/P":
			return []byte(`{"type":"Smart","now":"Smart dynamic","all":["X","Y"],"alive":false}`)
		case "/proxies/front":
			return []byte(fmt.Sprintf(`{"type":"Fallback","all":["REJECT","F"],"now":%q,"alive":true}`, front))
		case "/proxies/F":
			return []byte("{" + probeSnapshot(time.Now(), 23, gateURL) + "}")
		case compiler.RecoveryDelayPath("F"):
			calls = append(calls, "front")
			front = "F"
		case compiler.RecoveryDelayPath("P"):
			calls = append(calls, "pool")
			pool = "P"
		default:
			t.Fatal("unexpected target", path)
		}
		return []byte(`{"delay":23}`)
	}
	tick := func(at int64, deferProbe bool) {
		ObserveMedia(idx, nil, deferProbe, exits, events, budgets, at, get, func(string) bool { t.Fatal("unexpected cleanup"); return false })
	}
	for i := int64(1); i < 86400; i += 15 {
		tick(i, false)
	}
	down = true
	tick(86400, false)
	tick(86405, false)
	tick(86406, true)
	if len(calls) != 0 || events["HQ_IP"].To != "PROXY" || events["AI"].To != "REJECT" {
		t.Fatal("premature probe or changed policy", calls, events)
	}
	tick(86407, false)
	if !slices.Equal(calls, []string{"front"}) || events["AI"].Recheck != "front_ok" || budgets["HQ_IP"].Tried != 0 {
		t.Fatal("shared front", calls, budgets)
	}
	tick(86408, false)
	if events["AI"].To != "REJECT" || events["HQ_IP"].To != "PROXY" {
		t.Fatal("probe did not authorize a switch")
	}
	tick(86409, false)
	tick(87409, false)
	if !slices.Equal(calls, []string{"front", "pool"}) || len(budgets) != 0 || events["AI"].To != "pool:pool" || events["HQ_IP"].To != "pool:pool" {
		t.Fatal(calls, budgets, events)
	}
}

func TestFrontRecoveryBoundaries(t *testing.T) {
	for _, mode := range []string{"fixed", "stale", "reordered", "mixed", "missing", "variant", "other", "managed", "disabled", "moving", "pinned-parent", "invalid", "warm", "smart", "smart-fixed", "smart-empty", "smart-unknown", "smart-active"} {
		t.Run(mode, func(t *testing.T) {
			idx, _ := dependencyFixture()
			c := mediaCandidate{group: "A", member: "P", key: "AI", all: []string{"REJECT", "P"}, selected: "REJECT"}
			pool := `{"type":"Smart","now":"Smart dynamic","all":["X","Y"],"alive":false}`
			parent := `{"type":"Fallback","all":["REJECT","P"],"now":"REJECT"}`
			front := `{"type":"Fallback","all":["REJECT","F"],"now":"REJECT"}`
			sub := `{"type":"Smart","all":["one","two"],"now":"Smart dynamic","alive":false}`
			if strings.HasPrefix(mode, "smart") {
				idx.RecoveryFronts["front"] = []string{"sub"}
				idx.Subscriptions = map[string]string{"sub": "sub:demo"}
				front = `{"type":"Fallback","all":["sub"],"now":"sub"}`
				c.budget.Tried = 1
			}
			switch mode {
			case "fixed":
				front = strings.Replace(front, "{", `{"fixed":"REJECT",`, 1)
			case "stale":
				pool = strings.Replace(pool, "{", `{"fixed":"X",`, 1)
			case "reordered":
				pool = strings.Replace(pool, `"X","Y"`, `"Y","X"`, 1)
			case "mixed":
				idx.Fronts["Y"] = "different"
			case "missing":
				pool = ""
			case "variant":
				idx.Variants = map[string]map[string]string{"pool": {"x": "X2", "y": "Y"}}
			case "other":
				front = strings.Replace(front, `"F"`, `"foreign"`, 1)
			case "managed":
				idx.FastFronts = idx.RecoveryFronts
			case "disabled":
				idx.RecoveryFronts = nil
			case "pinned-parent":
				parent = strings.Replace(parent, "{", `{"fixed":"REJECT",`, 1)
			case "invalid":
				delete(idx.Nodes, "F")
			case "warm":
				c.budget.Pending = 1
			case "smart-fixed":
				sub = strings.Replace(sub, "{", `{"fixed":"one",`, 1)
			case "smart-empty":
				sub = strings.Replace(sub, `"one","two"`, `"REJECT"`, 1)
			case "smart-unknown":
				sub = strings.Replace(sub, "Smart dynamic", "unknown", 1)
			case "smart-active":
				sub = strings.Replace(sub, "false", "true", 1)
			}
			n := 0
			result, _ := checkDependency(&idx, c, func(path string) []byte {
				switch path {
				case "/proxies/A":
					return []byte(parent)
				case "/proxies/P":
					return []byte(pool)
				case "/proxies/front":
					raw := []byte(front)
					if mode == "moving" {
						front = ""
					}
					return raw
				case "/proxies/sub":
					if n > 0 {
						return []byte("{" + probeSnapshot(time.Now(), 15, gateURL) + "}")
					}
					return []byte(sub)
				case compiler.RecoveryDelayPath("sub"):
					n++
					return []byte(`{"delay":15}`)
				}
				t.Fatal("unsafe dependency request", path)
				return nil
			})
			if mode == "smart" {
				if n != 1 || result != "front_ok" {
					t.Fatal(n, result)
				}
			} else if n != 0 {
				t.Fatal("unexpected check", n)
			}
		})
	}
}

func TestTimeoutCompensation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		results []string
		want    int
	}{
		{"timeouts", []string{"timeout", "timeout", "timeout", "timeout", "timeout"}, 5},
		{"intermittent", []string{"timeout", "timeout", "failed", "timeout"}, 4},
		{"no response", []string{"", "", "", ""}, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx, exits := dependencyFixture()
			idx.RecoveryFronts = nil
			delete(exits, "hq_ip")
			events, budgets := map[string]MediaEvent{}, map[string]MediaBudget{}
			i := 0
			for at := int64(100); at < 400; at++ {
				ObserveMedia(idx, nil, false, exits, events, budgets, at, func(path string) []byte {
					switch path {
					case "/proxies/A":
						return []byte(`{"type":"Fallback","now":"REJECT","all":["REJECT","P"]}`)
					case "/proxies/P":
						return []byte(`{"type":"Fallback","now":"X","all":["X","Y"],"alive":false}`)
					case compiler.RecoveryDelayPath("P"):
						if i >= len(tc.results) {
							t.Fatal("unbounded retries")
						}
						i++
						return []byte(tc.results[i-1])
					default:
						t.Fatal(path)
					}
					return nil
				}, nil)
				if at == 148 && tc.want == 5 && (i != 4 || events["AI"].Recheck != "timeout_retry") {
					t.Fatal(events, budgets)
				}
				if at == 159 && i != 4 {
					t.Fatal("early compensation", i)
				}
			}
			if i != tc.want || events["AI"].To != "REJECT" {
				t.Fatal(i, events)
			}
			raw, _ := json.Marshal(events)
			if strings.Contains(string(raw), "http") {
				t.Fatal("leak")
			}
		})
	}
}

func TestLastFrontTimeoutGetsOnePoolConfirmation(t *testing.T) {
	idx, exits := dependencyFixture()
	delete(exits, "hq_ip")
	events := map[string]MediaEvent{}
	budgets := map[string]MediaBudget{}
	front, pool := "REJECT", "REJECT"
	probes, confirmations := 0, 0
	for now := int64(10); now < 300; now++ {
		ObserveMedia(idx, nil, false, exits, events, budgets, now, func(path string) []byte {
			switch path {
			case "/proxies/A":
				return []byte(fmt.Sprintf(`{"type":"Fallback","now":%q,"all":["REJECT","P"],"alive":true}`, pool))
			case "/proxies/P":
				return []byte(`{"type":"Fallback","now":"X","all":["X","Y"],"alive":false}`)
			case "/proxies/front":
				return []byte(fmt.Sprintf(`{"type":"Fallback","now":%q,"all":["REJECT","F"]}`, front))
			case "/connections":
				return []byte(`{"connections":[]}`)
			case "/proxies/F":
				return []byte("{" + probeSnapshot(time.Now(), 22, gateURL) + "}")
			case compiler.RecoveryDelayPath("F"):
				probes++
				if probes < 5 {
					return []byte("timeout")
				}
				if now != 70 {
					t.Fatal("retry at", now)
				}
				front = "F"
				return []byte(`{"delay":22}`)
			case compiler.RecoveryDelayPath("P"):
				if front != "F" || now != 71 {
					t.Fatal("wrong order", now)
				}
				confirmations++
				pool = "P"
				return []byte(`{"delay":18}`)
			default:
				t.Fatal("unexpected path", path)
			}
			return nil
		}, nil)
		if now == 58 && events["AI"].Recheck != "front_timeout_retry" {
			t.Fatal(events)
		}
	}
	if probes != 5 || confirmations != 1 || events["AI"].To != "pool:pool" || len(budgets) != 0 {
		t.Fatal(probes, confirmations, events, budgets)
	}
}
