// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

func TestSerialReturnDuringRetry(t *testing.T) {
	for _, mode := range []string{"bypass", "reached", "back", "crossed", "during-landing", "clock-jump", "late", "slow", "pin", "pool-pin", "stale", "shared", "unchanged", "no-room", "changed"} {
		t.Run(mode, func(t *testing.T) {
			idx := serialOutagePair()
			events := map[string]MediaEvent{"a": {To: "REJECT", At: 90}, "b": {To: "DIRECT", At: 95}}
			budgets := map[string]MediaBudget{"a": {Due: 99}, "b": {Due: 103, Tried: 1}}
			current, other := "REJECT", "fb"
			switch mode {
			case "bypass", "reached":
				other = "DIRECT"
				events["b"] = MediaEvent{To: "node:fb", At: 89}
				budgets["b"] = MediaBudget{Due: 103, Switch: "DIRECT"}
			case "stale":
				budgets["b"] = MediaBudget{Due: 135, Tried: 1}
			case "shared":
				idx.FrontPools["B"] = idx.FrontPools["A"]
			case "late":
				budgets["a"] = MediaBudget{Due: 101}
			}
			var calls []string
			pin := false
			get := func(path string) []byte {
				switch path {
				case "/proxies/A":
					if pin {
						return []byte(`{"type":"Fallback","fixed":"fa","now":"fa","all":["REJECT","fa"],"alive":true}`)
					}
					return []byte(`{"type":"Fallback","now":"` + current + `","all":["REJECT","fa"],"alive":true}`)
				case "/proxies/B":
					return []byte(`{"type":"Fallback","now":"` + other + `","all":["fb","DIRECT"],"alive":true}`)
				case "/proxies/pa", "/proxies/pb":
					if path == "/proxies/pb" && mode == "pool-pin" {
						return []byte(`{"type":"Fallback","fixed":"lb","now":"lb","all":["lb"],"alive":true}`)
					}
					id := path[len(path)-1:]
					return []byte(`{"type":"Fallback","now":"l` + id + `","all":["l` + id + `"],"alive":true}`)
				case "/proxies/la", "/proxies/lb":
					return []byte(`{"alive":true}`)
				case "front-streams":
					return []byte(`{"connections":[],"downloadTotal":100}`)
				case compiler.RecoveryDelayPath("fa"):
					calls = append(calls, "fa")
					if mode == "slow" {
						time.Sleep(1010 * time.Millisecond)
					}
					if mode != "unchanged" {
						current = "fa"
					}
					pin = mode == "pin"
				case compiler.RecoveryDelayPath("fb"):
					calls = append(calls, "fb")
				case compiler.RecoveryDelayPath("pa"):
					calls = append(calls, "pa")
				case compiler.RecoveryDelayPath("pb"):
					calls = append(calls, "pb")
					if mode == "during-landing" {
						time.Sleep(time.Until(time.Unix(budgets["a"].Due, 0)))
					}
				default:
					t.Fatal("unexpected request", path)
				}
				return []byte(`{"delay":12}`)
			}
			run := func(at int64) (bool, bool) {
				_, again, resume := ObserveFronts(idx, FrontChecks{ShortRequests: mode != "no-room"}, events, budgets, at, get, nil)
				return again, resume
			}
			at := int64(100)
			if mode == "reached" {
				at = time.Now().Unix() - 3
				budgets["a"] = MediaBudget{Due: at - 1}
				budgets["b"] = MediaBudget{Due: at + 2, Switch: "DIRECT"}
			}
			if mode == "crossed" || mode == "clock-jump" {
				at = time.Now().Unix() - 2
				if mode == "clock-jump" {
					at -= 5
				}
				budgets["a"] = MediaBudget{Due: at + 1, Tried: 1}
				budgets["b"] = MediaBudget{Due: at + 6, Tried: 1}
			}
			if mode == "during-landing" {
				// Cross the second boundary inside the landing read,
				// leaving margin on both sides of the one-second cap.
				time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(1500 * time.Millisecond)))
				at = time.Now().Unix()
				budgets["a"] = MediaBudget{Due: at + 1, Tried: 1}
				budgets["b"] = MediaBudget{Due: at + 6, Tried: 1}
			}
			again, resume := run(at)
			if len(calls) > 2 {
				t.Fatal("too many requests", calls)
			}
			switch mode {
			case "during-landing":
				if strings.Join(calls, ",") != "pb,fa" || !again || !resume || budgets["a"].Tried != 2 || budgets["a"].Due < at+7 {
					t.Fatal("lost due retry after bypass landing", calls, budgets)
				}
				calls = nil
				run(at + 2)
				if strings.Join(calls, ",") != "pa" || len(budgets) != 0 {
					t.Fatal("missing landing after delayed retry", calls, budgets)
				}
			case "reached":
				if strings.Join(calls, ",") != "fa,fb" || !again || !resume || !budgets["b"].Refresh || budgets["b"].Due < at+8 {
					t.Fatal("missed due primary or changed cooldown", calls, budgets)
				}
				calls = nil
				other = "fb"
				run(at + 4)
				if strings.Join(calls, ",") != "pa,pb" || len(budgets) != 0 {
					t.Fatal("did not validate both landings", calls, budgets)
				}
			case "bypass":
				if strings.Join(calls, ",") != "fa,pb" || budgets["b"].Due != 103 {
					t.Fatal("early retry of bypass", calls, budgets)
				}
				calls = nil
				run(102)
				if strings.Join(calls, ",") != "pa" {
					t.Fatal("lost landing", calls)
				}
				calls = nil
				run(103)
				if strings.Join(calls, ",") != "fb" {
					t.Fatal("first due retry", calls)
				}
			case "back", "pool-pin", "changed", "crossed":
				if strings.Join(calls, ",") != "fa,pa" || !again || !resume || !budgets["b"].Refresh || budgets["b"].Pending != 1 {
					t.Fatal("lost order or handoff", calls, events, budgets)
				}
				if mode == "changed" {
					other = "DIRECT"
				}
				calls = nil
				run(at + 2)
				if mode == "pool-pin" {
					if len(calls) != 0 {
						t.Fatal("pinned pool", calls)
					}
					return
				}
				if strings.Join(calls, ",") != "pb" || budgets["b"].Refresh || budgets["b"].Pending != 0 {
					t.Fatal("lost or repeated landing check", calls, budgets)
				}
			case "slow":
				if strings.Join(calls, ",") != "fa" || !resume || budgets["b"].Refresh {
					t.Fatal("spent exhausted slot", calls, budgets)
				}
			case "late", "clock-jump":
				if strings.Join(calls, ",") != "pb" {
					t.Fatal("prior deadline not respected", calls)
				}
			case "shared", "no-room", "stale", "pin", "unchanged":
				if budgets["b"].Refresh || (mode != "shared" && strings.Contains(strings.Join(calls, ","), "pa")) {
					t.Fatal("ineligible priority", calls, budgets)
				}
			}
		})
	}
}

// A deferred refresh is tied to a verified selection, not just a pool name.
func TestDeferredLandingEligibility(t *testing.T) {
	for _, mode := range []string{"fresh", "expired", "backward", "pinned", "missing", "low", "changed-members", "weak"} {
		t.Run(mode, func(t *testing.T) {
			idx := serialOutagePair()
			delete(idx.FastFronts, "A")
			idx.Weak = mode == "weak"
			ev := map[string]MediaEvent{"b": {To: "DIRECT", At: 100}}
			b := map[string]MediaBudget{"b": {Pending: 1, Refresh: true, Due: 130}}
			n := 0
			get := func(path string) []byte {
				switch path {
				case "/proxies/B":
					return []byte(`{"type":"Fallback","now":"DIRECT","all":["fb","DIRECT"],"alive":true}`)
				case "/proxies/pb":
					switch mode {
					case "pinned":
						return []byte(`{"type":"Fallback","now":"lb","fixed":"lb","all":["lb"],"alive":false}`)
					case "missing":
						return nil
					case "changed-members":
						return []byte(`{"type":"Fallback","now":"la","all":["la"],"alive":false}`)
					}
					return []byte(`{"type":"Fallback","now":"lb","all":["lb"],"alive":true}`)
				case compiler.RecoveryDelayPath("pb"):
					n++
					return []byte(`{"delay":42}`)
				}
				t.Fatal(path)
				return nil
			}
			now := int64(104)
			if mode == "expired" {
				now = 113
			} else if mode == "backward" {
				now = 99
			}
			ObserveFronts(idx, FrontChecks{ShortRequests: mode != "low"}, ev, b, now, get, nil)
			if (n == 1) != (mode == "fresh") || n > 1 || b["b"].Due != 130 || b["b"].Refresh != (mode == "missing") {
				t.Fatal("wrong refresh or changed deadline", n, b)
			}
		})
	}
}

func TestDuePairKeepsFreshWorker(t *testing.T) {
	idx := serialOutagePair()
	ev := map[string]MediaEvent{"a": {To: "REJECT", At: 80}, "b": {To: "DIRECT", At: 89}}
	b := map[string]MediaBudget{"a": {Due: 99}, "b": {Tried: 1, Due: 105}}
	var paths []string
	get := func(path string) []byte {
		switch path {
		case "/proxies/A":
			return []byte(`{"type":"Fallback","now":"fa","all":["REJECT","fa"],"alive":true}`)
		case "/proxies/B":
			return []byte(`{"type":"Fallback","now":"fb","all":["fb","DIRECT"],"alive":true}`)
		case compiler.RecoveryDelayPath("pa"):
			time.Sleep(1010 * time.Millisecond)
			paths = append(paths, "pa")
		case compiler.RecoveryDelayPath("pb"):
			paths = append(paths, "pb")
		case "/proxies/pa", "/proxies/pb":
			id := path[len(path)-1:]
			return []byte(`{"type":"Fallback","now":"l` + id + `","all":["l` + id + `"],"alive":true}`)
		case "/proxies/la", "/proxies/lb":
			return []byte(`{"alive":true}`)
		case "front-streams":
			return []byte(`{"connections":[],"downloadTotal":0}`)
		default:
			t.Fatal(path)
		}
		return []byte(`{"delay":20}`)
	}
	c := FrontChecks{ShortRequests: true}
	_, again, resume := ObserveFronts(idx, c, ev, b, 100, get, nil)
	if !again || !resume || !b["b"].Refresh || strings.Join(paths, ",") != "pa" {
		t.Fatal("missed handoff", b, paths)
	}
	ObserveFronts(idx, c, ev, b, 102, get, nil)
	if len(b) > 0 || strings.Join(paths, ",") != "pa,pb" {
		t.Fatal("missing landing", b, paths)
	}
}

func TestHealthySerialPairStaysIdle(t *testing.T) {
	idx := serialOutagePair()
	ev := map[string]MediaEvent{"a": {To: "node:fa", At: 80}, "b": {To: "node:fb", At: 80}}
	b := map[string]MediaBudget{}
	reads := 0
	get := func(path string) []byte {
		reads++
		switch path {
		case "/proxies/A":
			return []byte(`{"type":"Fallback","now":"fa","all":["REJECT","fa"],"alive":true}`)
		case "/proxies/B":
			return []byte(`{"type":"Fallback","now":"fb","all":["fb","DIRECT"],"alive":true}`)
		case "/proxies/pa", "/proxies/pb":
			id := path[len(path)-1:]
			return []byte(`{"type":"Fallback","now":"l` + id + `","all":["l` + id + `"],"alive":true}`)
		case "/proxies/la", "/proxies/lb":
			return []byte(`{"alive":true}`)
		case "front-streams":
			return []byte(`{"connections":[],"downloadTotal":100}`)
		}
		t.Fatal("unexpected request on healthy pair", path)
		return nil
	}
	for i := int64(0); i < 100; i++ {
		changed, again, resumed := ObserveFronts(idx, FrontChecks{ShortRequests: true}, ev, b, 100+i*6, get, nil)
		if changed || again || resumed || len(b) != 0 {
			t.Fatal("scheduled a healthy pair", i, b)
		}
	}
	t.Log("controller reads", reads)
}
