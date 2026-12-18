// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

func serialOutagePair() compiler.ReviewIndex {
	return compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"REJECT", "fa"}, "B": {"fb", "DIRECT"}},
		Paths: map[string]map[string]string{
			"A": {"A": "a", "REJECT": "REJECT", "fa": "node:fa"},
			"B": {"B": "b", "DIRECT": "DIRECT", "fb": "node:fb"},
		},
		Nodes:      map[string]string{"la": "a", "lb": "b", "fa": "fa", "fb": "fb"},
		Fronts:     map[string]string{"la": "A", "lb": "B"},
		FrontPools: map[string][]string{"A": {"pa"}, "B": {"pb"}},
		Pools:      map[string]string{"pa": "a", "pb": "b"},
		Members:    map[string][]string{"a": {"a"}, "b": {"b"}},
	}
}

func TestSerialFirstStallOrder(t *testing.T) {
	for _, tc := range []struct {
		mode, a, b, first string
	}{
		{"fresh", "pool", "pool", "A"},
		{"fresh", "short", "short", "A"},
		{"fresh", "stream", "stream", "A"},
		{"fresh", "short", "stream", "A"},
		{"older-B", "stream", "short", "B"},
		{"older-B", "short", "stream", "B"},
		{"older-A", "pool", "stream", "A"},
		{"fresh", "stale", "pool", "B"},
		{"fresh", "pool", "confirm", "B"},
		{"fresh", "confirm", "pool", "A"},
		{"parallel", "short", "short", ""},
		{"low", "pool", "pool", ""},
		{"shared", "pool", "pool", ""},
		{"non-direct", "pool", "pool", ""},
	} {
		for _, order := range []string{"AB", "BA"} {
			idx := serialOutagePair()
			if tc.mode == "shared" {
				idx.FastFronts["A"][1] = "fb"
			}
			if tc.mode == "non-direct" {
				idx.FastFronts["B"][1] = "standard"
			}
			r := frontRound{backup: tc.mode != "low", parallel: tc.mode == "parallel"}
			r.streams = streamSamples{received: 5, paths: map[string]progress{}}
			tested := map[string]bool{}
			for _, letter := range order {
				group := string(letter)
				id := strings.ToLower(group)
				kind := map[string]string{"A": tc.a, "B": tc.b}[group]
				due := int64(100)
				if tc.mode == "older-"+group {
					due--
				}
				b := MediaBudget{Suspect: id, Due: due}
				e := MediaEvent{Recheck: "pending"}
				switch kind {
				case "short":
					b.Seen, b.Quiet, b.Water, b.Other = due-8, 5, mark("x", 64), mark("y", 32)
				case "stream":
					b.Seen, b.Water, b.Due = due-8, mark(id, 32768), 0
					r.streams.paths["p"+id+"\x00l"+id] = progress{b.Water, 0}
					e.Recheck = ""
				case "stale":
					b.Seen = due - 3
				case "confirm":
					b.Tried, e.Recheck = 1, "confirm"
				}
				get := func(path string) []byte {
					switch path {
					case "/proxies/p" + id:
						alive := "false"
						if kind == "short" || kind == "stream" {
							alive = "true"
						}
						return []byte(`{"type":"Fallback","now":"l` + id + `","all":["l` + id + `"],"alive":` + alive + `}`)
					case "/proxies/l" + id:
						return []byte(`{"alive":true}`)
					}
					t.Fatal("unexpected request", path)
					return nil
				}
				before := b
				checkStall(&idx, group, id, "f"+id, 100, &b, &e, tested, get, &r)
				if b != before {
					t.Fatal("charged before dispatch", tc, order, group)
				}
			}
			first := tc.first
			if first == "" {
				first = order[:1]
			}
			if len(r.jobs) != 2 || r.jobs[0].group != first {
				t.Fatal("unexpected dispatch order", tc, order, r.jobs)
			}
		}
	}
}

func TestSerialFirstStallDoesNotChargeSibling(t *testing.T) {
	idx := serialOutagePair()
	events := map[string]MediaEvent{"a": {To: "node:fa", Recheck: "pending"}, "b": {To: "node:fb", Recheck: "pending"}}
	budgets := map[string]MediaBudget{"a": {Suspect: "a", Due: 100}, "b": {Suspect: "b", Due: 100}}
	var calls []string
	get := func(path string) []byte {
		switch path {
		case "/proxies/A":
			return []byte(`{"type":"Fallback","now":"fa","all":["REJECT","fa"],"alive":true}`)
		case "/proxies/B":
			return []byte(`{"type":"Fallback","now":"fb","all":["fb","DIRECT"],"alive":true}`)
		case "/proxies/pa", "/proxies/pb":
			id := path[len(path)-1:]
			return []byte(`{"type":"Fallback","now":"l` + id + `","all":["l` + id + `"],"alive":false}`)
		}
		if !strings.Contains(path, "/delay?") {
			t.Fatal("unexpected request", path)
		}
		calls = append(calls, strings.Split(path, "/")[2])
		return nil
	}
	for i, want := range []string{"la", "fa", "lb", "fb"} {
		ObserveFronts(idx, FrontChecks{ShortRequests: true}, events, budgets, int64(100+i), get, nil)
		if len(calls) != i+1 || calls[i] != want {
			t.Fatal("unexpected serial request", i, calls)
		}
		if i < 2 && budgets["b"] != (MediaBudget{Suspect: "b", Due: 100}) {
			t.Fatal("unserved sibling consumed a retry")
		}
	}
}

func TestVerifiedRejectClockAndHandoff(t *testing.T) {
	for _, mode := range []string{"early", "same-second", "due", "late", "serial-due", "serial-late", "serial-still-down", "serial-pinned-after", "expired", "reset", "no-budget", "pinned", "still-down", "pinned-after"} {
		t.Run(mode, func(t *testing.T) {
			idx := serialOutagePair()
			delete(idx.FastFronts, "B")
			events := map[string]MediaEvent{"a": {To: "node:fa", Recheck: "confirm"}}
			b := map[string]MediaBudget{"a": {Suspect: "a", Tried: 1, Due: 100}}
			serial := strings.HasPrefix(mode, "serial-")
			mode = strings.TrimPrefix(mode, "serial-")
			checks := FrontChecks{Parallel: !serial, ShortRequests: true}
			choice := "fa"
			retries, pools := 0, 0
			get := func(path string) []byte {
				switch path {
				case "/proxies/A":
					if choice == "pinned" {
						return []byte(`{"type":"Fallback","now":"fa","fixed":"fa","all":["REJECT","fa"],"alive":true}`)
					}
					return []byte(`{"type":"Fallback","now":"` + choice + `","all":["REJECT","fa"],"alive":true}`)
				case "/proxies/pa":
					return []byte(`{"type":"Fallback","now":"la","all":["la"],"alive":false}`)
				case compiler.RecoveryDelayPath("fa"):
					retries++
					if retries == 1 {
						choice = "REJECT"
						return nil
					}
					if mode == "pinned-after" {
						choice = "pinned"
					} else if mode != "still-down" {
						choice = "fa"
					}
					return []byte(`{"delay":15}`)
				case compiler.RecoveryDelayPath("pa"):
					pools++
					return []byte(`{"delay":18}`)
				}
				t.Fatal("unexpected request", path)
				return nil
			}
			run := func(now int64) (bool, bool) {
				_, wake, resume := ObserveFronts(idx, checks, events, b, now, get, nil)
				return wake, resume
			}
			start := time.Now().Unix()
			wake, resume := run(100)
			due := b["a"].Due
			if !wake || resume || retries != 1 || b["a"].Switch != "REJECT" || due < start+7 || due > time.Now().Unix()+7 {
				t.Fatal("first verified rejection did not carry its deadline", b)
			}
			switch mode {
			case "same-second":
				run(due - 7)
				due--
				run(due - 1)
				if b["a"].Due != due || retries != 1 || pools != 0 {
					t.Fatal("parallel same-second handoff changed the ordinary deadline", b)
				}
			case "early":
				run(due - 3)
				run(due - 1)
				if b["a"].Due != due || retries != 1 || pools != 0 {
					t.Fatal("early or postponed retry", b)
				}
			case "late":
				due += 2
			case "expired":
				due += 13
			case "reset":
				delete(b, "a")
			case "no-budget":
				checks = FrontChecks{}
			case "pinned":
				choice = "pinned"
			}
			wake, resume = run(due)
			switch mode {
			case "expired", "reset", "no-budget", "pinned":
				if retries != 1 || resume || pools != 0 {
					t.Fatal("invalidated clock triggered a retry", b)
				}
			case "still-down", "pinned-after":
				if retries != 2 || resume || wake || pools != 0 {
					t.Fatal("delay response authorized landing refresh", b)
				}
			default:
				if retries != 2 || !wake || !resume || pools != 0 {
					t.Fatal("missed the first due retry", b)
				}
				run(due + 1)
				if retries != 2 || pools != 1 || events["a"].To != "node:fa" {
					t.Fatal("handoff failed", b)
				}
			}
		})
	}
}

// Two existing landing slots can overlap their reads. The earlier pair
// cannot authorize the requests, and a single invalid result fails closed.
func TestParallelLandingReads(t *testing.T) {
	for _, mode := range []string{"pair", "third", "pin-admit", "pin-send", "changed", "invalid", "light", "weak", "no-budget"} {
		t.Run(mode, func(t *testing.T) {
			idx := serialOutagePair()
			delete(idx.FastFronts, "B")
			idx.FrontPools["A"] = []string{"pa", "pc"}
			if mode == "third" {
				idx.FrontPools["A"] = append(idx.FrontPools["A"], "pd")
			}
			idx.Weak = mode == "weak"
			checks := FrontChecks{Parallel: mode != "light", ShortRequests: mode != "no-budget"}
			events := map[string]MediaEvent{"a": {To: "REJECT", At: 1}}
			budgets := map[string]MediaBudget{}
			var reads, probes, inflight atomic.Int32
			var seenA, seenC atomic.Bool
			barriers := []chan struct{}{make(chan struct{}), make(chan struct{})}
			get := func(path string) []byte {
				if inflight.Add(1) > 1 && (!checks.Parallel || idx.Weak) {
					t.Error("serial worker overlapped controller calls")
				}
				defer inflight.Add(-1)
				switch path {
				case "/proxies/A":
					n := reads.Add(1)
					if mode == "pair" && n >= 2 && n <= 5 {
						done := barriers[(n-2)/2]
						if n%2 != 0 {
							close(done)
						} else {
							select {
							case <-done:
							case <-time.After(time.Second):
								t.Error("independent checks serialized", n)
							}
						}
					}
					if mode == "pin-admit" && n == 3 || mode == "pin-send" && n >= 4 {
						return []byte(`{"type":"Fallback","all":["REJECT","fa"],"fixed":"fa","now":"fa","alive":true}`)
					}
					if mode == "changed" && n >= 4 {
						return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"REJECT"}`)
					}
					if mode == "invalid" && n == 2 {
						return nil
					}
					return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"fa","alive":true}`)
				case compiler.RecoveryDelayPath("pa"):
					if seenA.Swap(true) {
						t.Error("duplicate pa")
					}
				case compiler.RecoveryDelayPath("pc"):
					if seenC.Swap(true) {
						t.Error("duplicate pc")
					}
				default:
					t.Error("unexpected request", path)
					return nil
				}
				probes.Add(1)
				return []byte(`{"delay":18}`)
			}
			ObserveFronts(idx, checks, events, budgets, 100, get, nil)
			switch mode {
			case "pin-admit", "pin-send", "changed", "invalid":
				if probes.Load() != 0 {
					t.Fatal("unauthorized request")
				}
			default:
				// Serial dispatch reads the selection immediately before
				// each inline request. Queued dispatch also checks on
				// admission and reads the selection after each response.
				want := int32(7)
				if !checks.Parallel || idx.Weak {
					want = 3
				}
				if probes.Load() != 2 || reads.Load() != want {
					t.Fatal("changed check count", probes.Load(), reads.Load())
				}
				if mode == "third" && budgets["a"].Pending != 1 {
					t.Fatal("extra slot consumed")
				}
			}
		})
	}
}
