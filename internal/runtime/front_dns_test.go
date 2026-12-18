// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

func TestFrontDNSSwitch(t *testing.T) {
	idx := compiler.ReviewIndex{
		Nodes:      map[string]string{"relay": "n", "other": "n"},
		Fronts:     map[string]string{"relay": "Front-a", "other": "Front-b"},
		FastFronts: map[string][]string{"Front-a": {"first", "DIRECT"}},
		Paths:      map[string]map[string]string{"Front-a": {"Front-a": "front:a", "first": "node:n1", "DIRECT": "DIRECT"}},
	}
	id := testConnectionID(1)
	row := `{"id":"` + id + `","start":"1970-01-01T00:01:35Z","metadata":{"network":"tcp","type":"Inner","destinationIP":"1.1.1.1","destinationPort":"443"},"chains":["relay","pool","Exit-music"],"upload":1,"download":8}`
	const direct = `{"type":"Fallback","alive":true,"now":"DIRECT","all":["first","DIRECT"]}`
	const first = `{"type":"Fallback","alive":true,"now":"first","all":["first","DIRECT"]}`
	status := direct
	rows := row
	reads, closes := 0, 0
	flip, fail := false, false
	get := func(path string) []byte {
		if path == "/connections" {
			reads++
			if flip {
				status = direct
			}
			return []byte(`{"connections":[` + rows + `]}`)
		}
		if path != "/proxies/Front-a" {
			t.Fatal(path)
		}
		return []byte(status)
	}
	closeOne := func(s string) bool {
		if s != id {
			t.Fatal("wrong connection")
		}
		closes++
		return !fail
	}
	state := map[string]MediaEvent{}
	run := func(now int64) bool {
		changed, _, _ := ObserveFronts(idx, FrontChecks{}, state, nil, now, get, closeOne)
		return changed
	}
	if !run(90) || run(91) || reads != 0 {
		t.Fatal("baseline churn")
	}
	status = strings.Replace(first, `["first","DIRECT"]`, `["DIRECT","first"]`, 1)
	if run(98) || reads != 0 {
		t.Fatal("accepted changed fallback")
	}
	status = first
	flip = true
	run(100)
	if closes != 0 || !state["front:a"].Retry || state["front:a"].From != "DIRECT" {
		t.Fatal("selection race")
	}
	flip = false
	status = first
	for _, pair := range [][2]string{{"relay", "other"}, {"Inner", "Mixed"}, {"1.1.1.1", "192.0.2.1"}, {"01:35", "01:41"}, {"01:35", "invalid"}, {id, "untrusted"}} {
		x := strings.Replace(row, pair[0], pair[1], 1)
		if pair[0] != id {
			x = strings.Replace(x, id, testConnectionID(2), 1)
		}
		state["front:a"] = MediaEvent{To: "node:n1", At: 100, Retry: true}
		rows = x
		run(110)
		if closes != 0 {
			t.Fatal(pair)
		}
	}
	rows = row
	status = direct
	fail = true
	run(112)
	if closes != 1 || !state["front:a"].Retry {
		t.Fatal("missed retry")
	}
	fail = false
	run(125)
	if closes != 2 || run(140) {
		t.Fatal("stable selection repeatedly closed")
	}
	state["front:a"] = MediaEvent{To: "DIRECT", At: 100, Retry: true}
	run(161)
	if closes != 2 || state["front:a"].Retry {
		t.Fatal("retry budget")
	}
}

func TestFrontDemand(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"Front-a": {"REJECT", "first", "backup"}},
		FrontPools: map[string][]string{"Front-a": {"pool", "pool"}},
		Paths:      map[string]map[string]string{"Front-a": {"Front-a": "front:a", "first": "node:n1", "backup": "node:n2", "REJECT": "REJECT"}},
	}
	state := map[string]MediaEvent{}
	budgets := map[string]MediaBudget{}
	current := "first"
	var hits []string
	get := func(path string) []byte {
		switch path {
		case "/proxies/Front-a":
			return []byte(`{"type":"Fallback","alive":true,"all":["REJECT","first","backup"],"now":"` + current + `"}`)
		case "/connections":
			return []byte(`{"connections":[]}`)
		case "/proxies/pool":
			return []byte(`{"alive":true}`)
		case compiler.RecoveryDelayPath("pool"):
			hits = append(hits, "pool")
		case compiler.RecoveryDelayPath("first"):
			hits = append(hits, "first")
		case compiler.RecoveryDelayPath("backup"):
			hits = append(hits, "backup")
		default:
			t.Fatal("unexpected probe", path)
		}
		return nil
	}
	run := func(now int64, want string) {
		hits = nil
		ObserveFronts(idx, FrontChecks{}, state, budgets, now, get, func(string) bool { t.Fatal("DNS"); return false })
		if got := strings.Join(hits, ","); got != want {
			t.Fatalf("%d: %q want %q", now, got, want)
		}
	}
	run(1, "")
	run(15, "")
	current = "backup"
	run(20, "pool")
	run(25, "")
	run(30, "first")
	run(40, "first")
	run(50, "")
	current = "first"
	run(55, "pool")
	run(70, "")
	current = "REJECT"
	run(100, "")
	run(110, "first")
	run(120, "backup")
	run(130, "")
	run(140, "first")
	current = "first"
	run(141, "pool")
	run(200, "")
	if len(budgets) != 0 {
		t.Fatal("unexpected pending work")
	}
}

func TestGenerationBounds(t *testing.T) {
	for _, n := range []int{0, 1, 128, 129} {
		v := "gen-" + strings.Repeat("a", n)
		if (txGenerationValue(v) == v) != (n > 0 && n <= 128) {
			t.Fatal(n)
		}
	}
}

func TestFrontSharedOutage(t *testing.T) {
	idx := compiler.ReviewIndex{
		Weak:       true,
		FastFronts: map[string][]string{"A": {"first", "DIRECT"}, "B": {"first", "DIRECT"}},
		FrontPools: map[string][]string{"A": {"shared"}, "B": {"shared"}},
		Paths: map[string]map[string]string{
			"A": {"A": "front:a", "first": "node:n1", "DIRECT": "DIRECT"},
			"B": {"B": "front:b", "first": "node:n1", "DIRECT": "DIRECT"},
		},
	}
	state := map[string]MediaEvent{}
	budgets := map[string]MediaBudget{}
	hits := 0
	const fallback = `{"type":"Fallback","alive":true,"all":["first","DIRECT"],"now":"DIRECT"}`
	status := strings.Replace(fallback, `"now":"DIRECT"`, `"now":"first"`, 1)
	get := func(path string) []byte {
		switch path {
		case "/proxies/shared":
			return []byte(`{"alive":true}`)
		case "/proxies/A", "/proxies/B":
			return []byte(status)
		case compiler.RecoveryDelayPath("shared"), compiler.RecoveryDelayPath("first"):
			hits++
			return []byte(`{"delay":123}`)
		default:
			t.Fatal(path)
			return nil
		}
	}
	run := func(ts int64, want int) {
		hits = 0
		ObserveFronts(idx, FrontChecks{}, state, budgets, ts, get, nil)
		if hits != want {
			t.Fatalf("at %d got %d want %d", ts, hits, want)
		}
	}
	run(1, 0)
	run(301, 0)
	status = strings.Replace(fallback, `"now"`, `"fixed":"DIRECT","now"`, 1)
	run(311, 0)
	run(321, 0)
	status = ""
	run(331, 0)
	status = fallback
	run(341, 1)
	run(351, 1)
	run(361, 0)
	run(371, 1)
	run(381, 0)
}

func TestFrontColdLanding(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"REJECT", "first"}},
		FrontPools: map[string][]string{"A": {"pool"}},
		Paths:      map[string]map[string]string{"A": {"A": "front:a", "first": "node:n1", "REJECT": "REJECT"}},
	}
	state := map[string]MediaEvent{}
	budgets := map[string]MediaBudget{}
	hits := 0
	body := ""
	get := func(path string) []byte {
		switch path {
		case "/proxies/A":
			return []byte(`{"type":"Fallback","alive":true,"all":["REJECT","first"],"now":"first"}`)
		case "/proxies/pool":
			return []byte(body)
		case compiler.RecoveryDelayPath("pool"):
			hits++
			return nil
		default:
			t.Fatal(path)
			return nil
		}
	}
	ObserveFronts(idx, FrontChecks{}, state, budgets, 1, get, nil)
	if hits != 0 {
		t.Fatal("missing status triggered check")
	}
	body = `{"alive":false}`
	ObserveFronts(idx, FrontChecks{}, state, budgets, 11, get, nil)
	ObserveFronts(idx, FrontChecks{}, state, budgets, 21, get, nil)
	if hits != 1 {
		t.Fatal("expected one repair", hits)
	}
}

func TestRejectResumeTransition(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"Front-a": {"REJECT", "first"}},
		Paths:      map[string]map[string]string{"Front-a": {"Front-a": "front:a", "first": "node:n1", "REJECT": "REJECT"}},
		FrontPools: map[string][]string{"Front-a": {"pool", "pool2"}},
	}
	for _, mode := range []string{"normal", "held", "pinned", "reordered", "absent", "unhealthy"} {
		t.Run(mode, func(t *testing.T) {
			s := map[string]MediaEvent{"front:a": {To: "REJECT"}}
			b := map[string]MediaBudget{"front:a": {Due: 106}}
			n, p := 0, 0
			get := func(path string) []byte {
				switch path {
				case "/proxies/Front-a":
					v := `{"type":"Fallback","alive":true,"all":["REJECT","first"],"now":"REJECT"}`
					if n > 0 && mode != "held" {
						v = strings.Replace(v, `"now":"REJECT"`, `"now":"first"`, 1)
						switch mode {
						case "pinned":
							v = strings.Replace(v, "{", `{"fixed":"first",`, 1)
						case "reordered":
							v = strings.Replace(v, `["REJECT","first"]`, `["first","REJECT"]`, 1)
						case "absent":
							return nil
						case "unhealthy":
							v = strings.Replace(v, "true", "false", 1)
						}
					}
					return []byte(v)
				case "/connections":
					return []byte(`{"connections":[]}`)
				case compiler.RecoveryDelayPath("first"):
					n++
				case compiler.RecoveryDelayPath("pool"), compiler.RecoveryDelayPath("pool2"):
					p++
				default:
					t.Fatal(path)
				}
				return []byte(`{"delay":100}`)
			}
			var wake bool
			run := func(now int64) {
				_, wake, _ = ObserveFronts(idx, FrontChecks{}, s, b, now, get, func(string) bool { t.Fatal("close"); return false })
			}
			run(105)
			if wake || n+p != 0 {
				t.Fatal("early probe")
			}
			run(106)
			if n != 1 {
				t.Fatal(n)
			}
			if p != 0 || s["front:a"].To != "REJECT" || wake != (mode == "normal") {
				t.Fatal("incorrect recovery handoff", p, wake, s)
			}
			if wake {
				run(107)
				if wake || p != 2 || s["front:a"].To != "node:n1" {
					t.Fatal("missing or repeated refresh", p, wake, s)
				}
			}
		})
	}
}

// A healthy REJECT adapter is not a working path. A missing member list
// must not turn an unverified selection into a healthy front.
func TestReviewRejectFront(t *testing.T) {
	idx := compiler.ReviewIndex{
		Nodes:  map[string]string{"relay": "n"},
		Fronts: map[string]string{"relay": "A"},
		Paths:  map[string]map[string]string{"A": {"A": "front:a", "first": "node:one", "REJECT": "REJECT"}},
	}
	for _, tc := range []struct{ now, all, want string }{
		{"REJECT", `["REJECT","first"]`, "blocked"},
		{"REJECT", `["first"]`, "unknown"},
		{"first", `["REJECT","first"]`, "ok"},
	} {
		doc := `{"proxies":{"relay":{"alive":true},"A":{"type":"Fallback","alive":true,"now":"` + tc.now + `","all":` + tc.all + `}}}`
		h := ReviewHealth(idx, []byte(doc))["nodes"].(map[string]health)["n"]
		got := "unknown"
		if h.Front != nil {
			got = "blocked"
			if *h.Front {
				got = "ok"
			}
		}
		if got != tc.want {
			t.Errorf("front %s got %s want %s", tc.now, got, tc.want)
		}
	}
}

func TestConcurrentRejectRecovery(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"REJECT", "one"}, "B": {"REJECT", "two"}},
		FrontPools: map[string][]string{"A": {"shared"}, "B": {"shared"}},
		Paths: map[string]map[string]string{
			"A": {"A": "front:a", "one": "node:one", "REJECT": "REJECT"},
			"B": {"B": "front:b", "two": "node:two", "REJECT": "REJECT"},
		},
	}
	events := map[string]MediaEvent{"front:a": {To: "REJECT"}, "front:b": {To: "REJECT"}}
	budgets := map[string]MediaBudget{"front:a": {Due: 100}, "front:b": {Due: 100}}
	selected := map[string]string{"one": "REJECT", "two": "REJECT"}
	probes, pools := 0, 0
	get := func(path string) []byte {
		for _, n := range []string{"one", "two"} {
			if path == compiler.RecoveryDelayPath(n) {
				selected[n] = n
				probes++
				return []byte(`{"delay":14}`)
			}
		}
		switch path {
		case "/proxies/A", "/proxies/B":
			name := idx.FastFronts[strings.TrimPrefix(path, "/proxies/")][1]
			return []byte(`{"type":"Fallback","alive":true,"all":["REJECT","` + name + `"],"now":"` + selected[name] + `"}`)
		case compiler.RecoveryDelayPath("shared"):
			pools++
			return []byte(`{"delay":20}`)
		default:
			t.Fatal(path)
			return nil
		}
	}
	if changed, again, _ := ObserveFronts(idx, FrontChecks{}, events, budgets, 100, get, nil); !changed || !again || probes != 2 || pools != 0 {
		t.Fatal("expected one handoff for two fronts", probes, pools)
	}
	if changed, again, _ := ObserveFronts(idx, FrontChecks{}, events, budgets, 101, get, nil); !changed || again || pools != 1 || len(budgets) != 0 {
		t.Fatal("expected one shared pool refresh", pools, budgets)
	}
}

func TestFrontOverdueLandingAfterPause(t *testing.T) {
	const key = "front:a"
	const active = `{"type":"Fallback","all":["REJECT","f"],"now":"f","alive":true}`
	const failed = `{"type":"Fallback","all":["l"],"now":"l","alive":false}`
	const good = `{"delay":30}`
	for _, mode := range []string{"outage", "reachable", "dip", "lost", "fresh", "low", "weak", "pinned", "changed", "unknown", "healthy"} {
		t.Run(mode, func(t *testing.T) {
			idx := compiler.ReviewIndex{
				Weak:       mode == "weak",
				Nodes:      map[string]string{"l": "land", "f": "first"},
				Paths:      map[string]map[string]string{"A": {"A": key, "f": "node:first", "REJECT": "REJECT"}},
				Fronts:     map[string]string{"l": "A"},
				FastFronts: map[string][]string{"A": {"REJECT", "f"}},
				FrontPools: map[string][]string{"A": {"pool"}},
				Pools:      map[string]string{"pool": "p"}, Members: map[string][]string{"p": {"land"}},
			}
			pool, front := failed, active
			ev := map[string]MediaEvent{key: {To: "node:first", Recheck: "target"}}
			b := map[string]MediaBudget{key: {Tried: 2, Suspect: "land", Due: 106}}
			var queries []string
			get := func(path string) []byte {
				switch path {
				case "/proxies/A":
					return []byte(front)
				case "/proxies/pool":
					return []byte(pool)
				case "/proxies/l":
					return []byte(`{"alive":true}`)
				case "front-streams":
					return nil
				case compiler.RecoveryDelayPath("pool"):
					queries = append(queries, "pool")
				case compiler.RecoveryDelayPath("f"):
					queries = append(queries, "front")
					front = strings.Replace(active, `"now":"f"`, `"now":"REJECT"`, 1)
				case "/proxies/l/delay?timeout=2000&expected=204&url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204":
					queries = append(queries, "independent")
					if mode == "reachable" {
						return []byte(good)
					}
				default:
					t.Fatal("unexpected call", path)
				}
				return nil
			}
			run := func(now int64) {
				ObserveFronts(idx, FrontChecks{ShortRequests: mode != "low"}, ev, b, now, get, nil)
			}
			switch mode {
			case "fresh":
				run(118)
			case "weak", "low":
				run(160)
			case "pinned", "changed", "unknown", "healthy":
				switch mode {
				case "pinned":
					pool = strings.Replace(failed, `"now"`, `"fixed":"l","now"`, 1)
				case "changed":
					pool = strings.Replace(failed, `["l"]`, `["l","x"]`, 1)
				case "unknown":
					pool = ""
				case "healthy":
					pool = strings.Replace(failed, "false", "true", 1)
				}
				run(160)
				run(164)
				if len(queries) != 0 {
					t.Fatal("unverified or healthy pool", queries)
				}
				return
			default:
				// The worker was unavailable for several ticks. A previous
				// alternate success no longer identifies the failed hop.
				run(160)
				run(162)
				if len(queries) != 0 || ev[key].Recheck != "pending" || b[key].Due != 163 {
					t.Fatal("stale alternate masked a new outage", queries, ev, b)
				}
				if mode == "dip" || mode == "lost" {
					if mode == "lost" {
						pool = strings.Replace(failed, "false", "true", 1)
					}
					ObserveFronts(idx, FrontChecks{}, ev, b, 163, get, nil)
					run(166)
					if mode == "dip" && (!slices.Equal(queries, []string{"pool"}) || b[key].Due != 253) ||
						mode == "lost" && len(queries) != 0 {
						t.Fatal("extra check survived lost eligibility", queries, b)
					}
					return
				}
				run(163)
				if mode == "outage" {
					run(166)
					run(167)
					if strings.Join(queries, ",") != "independent,front" || ev[key].To != "REJECT" {
						t.Fatal("did not revalidate the front", queries, ev)
					}
					return
				}
				run(168)
				if !slices.Equal(queries, []string{"independent"}) {
					t.Fatal("early pool check", queries)
				}
				// A second pause cannot repeatedly reopen the same budget.
				run(190)
				run(210)
				if strings.Join(queries, ",") != "independent,pool" || b[key].Due != 280 {
					t.Fatal("unbounded retry", queries, b)
				}
				return
			}
			if !slices.Equal(queries, []string{"pool"}) {
				t.Fatal("ordinary cooldown changed", queries)
			}
		})
	}
}

func TestFrontPausedRecheckPriority(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"REJECT", "fa"}, "B": {"fb", "DIRECT"}},
		Paths:      map[string]map[string]string{"B": {"DIRECT": "DIRECT"}},
		FrontPools: map[string][]string{"A": {"pa"}, "B": {"pb"}},
		Fronts:     map[string]string{"la": "A", "lb": "B"},
		Nodes:      map[string]string{"la": "a", "lb": "b", "fb": "fb"},
		Pools:      map[string]string{"pa": "a", "pb": "b"},
		Members:    map[string][]string{"a": {"a"}, "b": {"b"}},
	}
	get := func(path string) []byte {
		switch path {
		case "/proxies/pa":
			return []byte(`{"type":"Fallback","all":["la"],"now":"la","alive":false}`)
		case "/proxies/pb":
			return []byte(`{"type":"Fallback","all":["lb"],"now":"lb","alive":false}`)
		default:
			t.Fatalf("unexpected controller request %q", path)
			return nil
		}
	}
	for _, tc := range []struct {
		order, first string
		seen         int64
		tried        int
	}{{"AB", "B", 100, 0}, {"BA", "B", 100, 0}, {"AB", "A", 0, 0}, {"AB", "A", 100, 1}, {"BA", "A", 100, 1}} {
		b := map[string]MediaBudget{
			"A": {Suspect: "a", Due: 103, Seen: tc.seen, Tried: tc.tried},
			"B": {Suspect: "b", Due: 103},
		}
		round := frontRound{backup: true}
		tested := map[string]bool{}
		for _, label := range tc.order {
			group := string(label)
			state := b[group]
			e := MediaEvent{Recheck: "pending"}
			if state.Tried == 1 {
				e.Recheck = "confirm"
			}
			checkStall(&idx, group, group, map[string]string{"A": "fa", "B": "fb"}[group], 103, &state, &e, tested, get, &round)
			if state != b[group] {
				t.Fatal("queued work already charged", group, state)
			}
		}
		if len(round.jobs) != 2 || round.jobs[0].group != tc.first {
			t.Fatal("wrong serial order", tc, round.jobs)
		}
	}
}

// Both groups and members must be validated against the active configuration.
// The observer is never allowed to select a proxy.
func TestEstablishedFrontFailure(t *testing.T) {
	const key = "front:a"
	const active = `{"type":"Fallback","all":["REJECT","f"],"now":"f","alive":true}`
	const failed = `{"type":"Fallback","all":["l"],"now":"l","alive":false}`
	const healthy = `{"type":"Fallback","all":["l"],"now":"l","alive":true}`
	const ok = `{"delay":18}`
	idx := compiler.ReviewIndex{
		Nodes:      map[string]string{"l": "land", "f": "first"},
		Paths:      map[string]map[string]string{"A": {"A": key, "f": "node:first", "REJECT": "REJECT"}},
		Fronts:     map[string]string{"l": "A"},
		FastFronts: map[string][]string{"A": {"REJECT", "f"}},
		FrontPools: map[string][]string{"A": {"pool"}},
		Pools:      map[string]string{"pool": "p"}, Members: map[string][]string{"p": {"land"}},
	}
	pool, front, leaf := healthy, active, `{"alive":true}`
	var alt, first, stream string
	var probes []string
	flip := false
	get := func(path string) []byte {
		switch path {
		case "/proxies/A":
			return []byte(front)
		case "/proxies/pool":
			return []byte(pool)
		case "front-streams":
			return []byte(stream)
		case "/proxies/l":
			return []byte(leaf)
		case compiler.RecoveryDelayPath("pool"):
			probes = append(probes, "primary")
			return []byte(ok)
		case compiler.RecoveryDelayPath("f"):
			probes = append(probes, "front")
			if flip {
				front = strings.Replace(active, `"now":"f"`, `"now":"REJECT"`, 1)
			}
			return []byte(first)
		case "/proxies/l/delay?timeout=2000&expected=204&url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204":
			probes = append(probes, "alternate")
			return []byte(alt)
		default:
			t.Fatal("unexpected call", path)
			return nil
		}
	}
	events := map[string]MediaEvent{key: {To: "node:first"}}
	budgets := map[string]MediaBudget{}
	run := func(now int64) bool {
		_, again, _ := ObserveFronts(idx, FrontChecks{}, events, budgets, now, get, nil)
		return again
	}
	for _, v := range []string{"", healthy, strings.Replace(failed, `"l"]`, `"x","l"]`, 1), strings.Replace(failed, "Fallback", "Selector", 1), strings.Replace(failed, `"now"`, `"fixed":"l","now"`, 1)} {
		pool = v
		run(1)
		run(6)
	}
	pool = failed
	idx.Variants = map[string]map[string]string{"p": {"land": "different"}}
	run(7)
	run(11)
	idx.Variants = nil
	front = strings.Replace(active, `"now"`, `"fixed":"f","now"`, 1)
	run(12)
	run(16)
	front = active
	run(17)
	run(19)
	pool = healthy
	run(20)
	if len(probes) > 0 || len(budgets) > 0 || events[key].Recheck != "" {
		t.Fatal("premature", events, budgets)
	}
	// Only a pending, independently failed long download may carry its
	// confirmation across the client closing the socket.
	for _, tc := range []struct {
		raw  string
		at   int64
		want int
	}{
		{`{"downloadTotal":20000,"connections":[]}`, 32, 2},
		{`{"downloadTotal":20000,"connections":[]}`, 40, 1},
		{`{"connections":[]}`, 32, 1},
		{`{"downloadTotal":20000}`, 32, 1},
		{`{"downloadTotal":20000,"connections":[{"id":"other","metadata":{"type":"HTTP","network":"tcp"},"chains":["l","pool"],"download":21000}]}`, 32, 1},
	} {
		stream = `{"downloadTotal":20000,"connections":[{"id":"old","metadata":{"type":"HTTP","network":"tcp"},"chains":["l","pool"],"download":20000}]}`
		run(21)
		run(30)
		stream = tc.raw
		run(tc.at)
		if len(probes) != tc.want || probes[0] != "alternate" || tc.want == 2 && probes[1] != "front" {
			t.Fatal("closed stream confirmation", tc, probes, budgets)
		}
		probes = nil
		events[key] = MediaEvent{To: "node:first"}
		delete(budgets, key)
	}
	// Large downloads: progress, silence, and a quiet but healthy stream.
	stream = `{"connections":[{"metadata":{"type":"HTTP","network":"tcp"},"chains":["l","pool"],"download":17000}]}`
	alt = ok
	run(21)
	stream = strings.Replace(stream, "17000", "20000", 1)
	run(36)
	run(39)
	if len(probes) != 0 {
		t.Fatal("healthy progress", probes)
	}
	run(51)
	run(68)
	run(160)
	if len(probes) != 1 || events[key].Recheck != "" {
		t.Fatal("persistent idle", probes, events)
	}
	// A server may send its initial bytes before the client uploads
	// a large request. Only after both directions stop may a check run.
	probes = nil
	for i, up := range []string{"32768", "98304", "163840"} {
		stream = `{"connections":[{"id":"upload","metadata":{"type":"HTTP","network":"tcp"},"chains":["l","pool"],"download":20000,"upload":` + up + `}]}`
		run(100 + int64(i)*9)
	}
	if len(probes) != 0 {
		t.Fatal("upload still progressing", probes)
	}
	run(126)
	run(137)
	if strings.Join(probes, ",") != "alternate" {
		t.Fatal("lost stall after upload or exceeded budget", probes)
	}
	// A larger moving transfer must not hide the smaller stalled one.
	probes = nil
	stream = `{"connections":[{"id":"one","metadata":{"type":"HTTP","network":"tcp"},"chains":["l","pool"],"download":22000},{"id":"two","metadata":{"type":"HTTP","network":"tcp"},"chains":["l","pool"],"download":61000}]}`
	run(161)
	stream = strings.NewReplacer("61000", "81000", "one", "new").Replace(stream)
	run(169)
	if len(probes) != 0 {
		t.Fatal("different connection at same offset")
	}
	stream = strings.Replace(stream, "81000", "91000", 1)
	run(177)
	stream = strings.Replace(stream, "91000", "101000", 1)
	run(185)
	if len(probes) != 1 {
		t.Fatal("hidden stall or repeated check", probes)
	}
	probes = nil
	stream = ""
	run(186)
	leaf = `{"alive":false,"history":[{"delay":0}]}`
	alt = ok
	run(191)
	run(194)
	run(214)
	if strings.Join(probes, ",") != "alternate" || events[key].Recheck != "target" {
		t.Fatal("detector", probes, events)
	}
	leaf = `{"alive":true}`
	run(215)
	pool = failed
	alt = ""
	first = ok
	run(216)
	if !run(219) || run(220) || events[key].Recheck != "landing" {
		t.Fatal("landing", probes, events)
	}
	run(222)
	run(282)
	if strings.Join(probes, ",") != "alternate,alternate,front" {
		t.Fatal("budget", probes)
	}
	first = ""
	flip = true
	run(311)
	if !run(314) || !run(315) {
		t.Fatal("transition", probes, events)
	}
	run(316)
	if events[key].To != "REJECT" || events[key].Recheck != "" || budgets[key].Suspect != "" {
		t.Fatal(events, budgets)
	}

	// An alternate URL only proves reachability. One bounded check of
	// the original pool URL can revive the guard after a transient outage.
	for _, pinned := range []bool{false, true} {
		events[key] = MediaEvent{To: "node:first"}
		delete(budgets, key)
		front, pool, alt, probes = active, failed, ok, nil
		run(400)
		run(403)
		run(408)
		if strings.Join(probes, ",") != "alternate" {
			t.Fatal("original URL retried too early", probes)
		}
		if pinned {
			pool = strings.Replace(failed, `"now"`, `"fixed":"l","now"`, 1)
		}
		run(409)
		run(420)
		want := "alternate,primary"
		if pinned {
			want = "alternate"
		}
		if strings.Join(probes, ",") != want || events[key].To != "node:first" {
			t.Fatal(pinned, probes, events)
		}
	}

	// Waiting for a first response needs an unchanged upload counter
	// and the same connection. A single new byte cancels that suspicion.
	pool, probes = healthy, nil
	stream = `{"connections":[{"id":"a","metadata":{"type":"HTTP","network":"tcp"},"chains":["l","pool"],"upload":312}]}`
	run(500)
	stream = strings.Replace(stream, "312", "360", 1)
	run(509)
	stream = strings.Replace(stream, `"a"`, `"b"`, 1)
	run(518)
	run(525)
	if len(probes) != 0 {
		t.Fatal(probes)
	}
	run(526)
	run(540)
	stream = strings.Replace(stream, `"upload"`, `"download":1,"upload"`, 1)
	run(550)
	if strings.Join(probes, ",") != "alternate" || len(budgets) != 0 {
		t.Fatal(probes, budgets)
	}

	// No native failure mark. The same unanswered request must be
	// enough to start both checks, but only the core may change policy.
	probes, alt, first, flip = nil, "", "", false
	stream = strings.Replace(stream, `"download":1,`, "", 1)
	run(560)
	if !run(568) || events[key].Recheck != "confirm" || run(569) {
		t.Fatal("first response recheck", probes, events)
	}
	if strings.Join(probes, ",") != "alternate,front" || events[key].To != "node:first" {
		t.Fatal("premature policy change", probes, events)
	}
}

func TestStreamSamples(t *testing.T) {
	idx := compiler.ReviewIndex{FastFronts: map[string][]string{"A": {"front"}}, Fronts: map[string]string{"n": "A"}, Nodes: map[string]string{"n": "id"}, Pools: map[string]string{"pool": "id"}}
	const row = `{"metadata":{"type":"HTTP","network":"tcp"},"chains":["n","pool"],"download":16384}`
	waiting := strings.Replace(row, `"download":16384`, `"id":"x","upload":16383`, 1)
	for _, bad := range []string{
		strings.Replace(row, "HTTP", "Inner", 1),
		strings.Replace(row, "tcp", "udp", 1),
		strings.Replace(row, `"network":"tcp"`, `"network":"udp","sniffHost":"quic.example","destinationPort":"443","destinationIP":"2001:db8::2"`, 1),
		strings.Replace(row, "tcp", "quic", 1),
		strings.Replace(row, `"download":16384`, `"download":null`, 1),
		strings.Replace(row, `"chains":["n","pool"]`, `"chains":[]`, 1),
		strings.Replace(row, "16384", "16383", 1),
		strings.Replace(row, "pool", "other", 1),
		strings.Replace(waiting, "HTTP", "Inner", 1),
		strings.Replace(waiting, `"id":"x",`, "", 1),
		strings.Replace(waiting, "16383", "16384", 1),
		strings.Replace(waiting, "16383", "0", 1),
		strings.Repeat(" ", 256<<10) + row, "{",
	} {
		var sample streamSamples
		if pair, _ := sample.sample(&idx, "pool", "n", func(string) []byte { return []byte(`{"connections":[` + bad + `]}`) }); pair != (progress{}) {
			t.Fatal("invalid flow accepted")
		}
	}
	var sample streamSamples
	calls := 0
	get := func(k string) []byte {
		calls++
		return []byte(`{"connections":[` + waiting + "," + row + "," + strings.Replace(row, "16384", "20480", 1) + `]}`)
	}
	pair, present := sample.sample(&idx, "pool", "n", get)
	other, found := sample.sample(&idx, "pool", "other", get)
	if !present || pair != (progress{mark("", 20480), mark("", 16384)}) || found || other != (progress{}) || calls != 1 {
		t.Fatal("flow scope or duplicate reads")
	}
	// TCP over IPv6 is still observable. An offloaded transfer may raise
	// the global counter without an attributable connection.
	v6 := strings.Replace(row, `"network":"tcp"`, `"network":"tcp","destinationIP":"2001:db8::1"`, 1)
	var ip6, offloaded streamSamples
	ip6.read(&idx, []byte(`{"downloadTotal":16384,"connections":[`+v6+`]}`), 32768)
	offloaded.read(&idx, []byte(`{"downloadTotal":32768,"connections":[]}`), 32768)
	if len(ip6.paths) != 1 || offloaded.received <= ip6.received || len(offloaded.paths) != 0 {
		t.Fatal("counter-only traffic must not implicate a front")
	}
}

func TestFrontStaggeredRecovery(t *testing.T) {
	for _, tc := range []struct {
		name       string
		many, weak bool
		due        []int64
	}{
		{"single", false, false, []int64{106, 112, 124, 148, 196}},
		{"pair", true, false, []int64{106, 112, 118, 148, 196}},
		{"weak", true, true, []int64{106, 118, 142, 190, 286}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := compiler.ReviewIndex{
				Weak:       tc.weak,
				FastFronts: map[string][]string{"A": {"first", "DIRECT"}},
				Paths:      map[string]map[string]string{"A": {"A": "front:a", "first": "node:f", "DIRECT": "DIRECT"}},
			}
			if tc.many {
				idx.FastFronts["B"] = []string{"second", "DIRECT"}
			}
			events := map[string]MediaEvent{}
			budgets := map[string]MediaBudget{}
			hits := 0
			get := func(path string) []byte {
				switch path {
				case "/proxies/A":
					return []byte(`{"type":"Fallback","alive":true,"all":["first","DIRECT"],"now":"DIRECT"}`)
				case compiler.RecoveryDelayPath("first"):
					hits++
				}
				return nil
			}
			run := func(at int64) { ObserveFronts(idx, FrontChecks{Parallel: true}, events, budgets, at, get, nil) }
			run(100)
			for n, at := range tc.due {
				run(at - 1)
				if hits != n || budgets["front:a"].Due != at {
					t.Fatal("early or wrong deadline", n, hits, budgets)
				}
				run(at)
				if hits != n+1 {
					t.Fatal("missing retry", at, hits)
				}
			}
		})
	}
}

// Recover the first hop for a reject guard and a direct fallback together.
// The old path stays visible until a fresh controller sample, even if
// the delay request succeeded. Changing a selection by hand blocks repair.
func TestFrontRecoveryPair(t *testing.T) {
	for _, mode := range []string{"parallel", "serial", "weak", "pinned", "unchanged", "shared"} {
		t.Run(mode, func(t *testing.T) {
			idx := compiler.ReviewIndex{
				Weak:       mode == "weak",
				FastFronts: map[string][]string{"A": {"REJECT", "fa"}, "B": {"fb", "DIRECT"}},
				FrontPools: map[string][]string{"A": {"pa"}, "B": {"pb"}},
				Paths: map[string]map[string]string{
					"A": {"A": "front:a", "fa": "node:fa", "REJECT": "REJECT"},
					"B": {"B": "front:b", "fb": "node:fb", "DIRECT": "DIRECT"},
				},
			}
			if mode == "shared" {
				idx.FrontPools["B"] = []string{"pa"}
			}
			events := map[string]MediaEvent{"front:a": {To: "REJECT"}, "front:b": {To: "DIRECT"}}
			budgets := map[string]MediaBudget{"front:a": {Due: 5}, "front:b": {Due: 5}}
			var calls, active atomic.Int32
			var switched atomic.Bool
			get := func(path string) []byte {
				switch path {
				case "/proxies/A", "/proxies/B":
					status := `{"type":"Fallback","alive":true,"all":["REJECT","fa"],"now":"REJECT"}`
					to := "fa"
					if path == "/proxies/B" {
						status = `{"type":"Fallback","alive":true,"all":["fb","DIRECT"],"now":"DIRECT"}`
						to = "fb"
					}
					if switched.Load() {
						if mode == "pinned" {
							return []byte(strings.Replace(status, `"now"`, `"fixed":"`+to+`","now"`, 1))
						}
						if mode != "unchanged" {
							status = strings.Split(status, `"now"`)[0] + `"now":"` + to + `"}`
						}
					}
					return []byte(status)
				case compiler.RecoveryDelayPath("fa"), compiler.RecoveryDelayPath("fb"), compiler.RecoveryDelayPath("pa"), compiler.RecoveryDelayPath("pb"):
					n := calls.Add(1)
					defer active.Add(-1)
					if active.Add(1) > 1 && (mode == "weak" || mode == "serial") {
						t.Error("overlap")
					}
					if mode == "parallel" {
						end := time.Now().Add(time.Second)
						for calls.Load()%2 != 0 && time.Now().Before(end) {
							time.Sleep(time.Millisecond)
						}
						if calls.Load()%2 != 0 {
							t.Error("serial wait")
						}
					}
					if n == 2 {
						switched.Store(true)
					}
					return []byte(`{"delay":12}`)
				default:
					t.Error("unexpected request", path)
					return nil
				}
			}
			run := func(at int64) bool {
				_, wake, resumed := ObserveFronts(idx, FrontChecks{Parallel: mode != "serial"}, events, budgets, at, get, nil)
				if resumed != (mode == "serial" && at == 5) {
					t.Fatal("invalid serial handoff", at, resumed)
				}
				return wake
			}
			expected := mode != "pinned" && mode != "unchanged"
			if run(5) != expected || calls.Load() != 2 || events["front:a"].To != "REJECT" || events["front:b"].To != "DIRECT" {
				t.Fatal("invalid handoff", calls.Load(), events)
			}
			want := int32(4)
			if mode == "shared" {
				want = 3
			}
			if !expected {
				want = 2
			}
			if run(6) || calls.Load() != want || expected && len(budgets) != 0 {
				t.Fatal("refresh", calls.Load(), events, budgets)
			}
		})
	}
}

func TestFrontStallPair(t *testing.T) {
	idx := compiler.ReviewIndex{
		Nodes:      map[string]string{"a": "a", "b": "b", "fa": "fa", "fb": "fb"},
		FastFronts: map[string][]string{"A": {"fa", "DIRECT"}, "B": {"fb", "DIRECT"}},
		FrontPools: map[string][]string{"A": {"pa"}, "B": {"pb"}},
		Fronts:     map[string]string{"a": "A", "b": "B"},
		Paths:      map[string]map[string]string{"A": {"A": "front:a", "fa": "node:fa"}, "B": {"B": "front:b", "fb": "node:fb"}},
		Members:    map[string][]string{"a": {"a"}, "b": {"b"}}, Pools: map[string]string{"pa": "a", "pb": "b"},
	}
	for _, mode := range []string{"parallel", "serial", "weak", "shared", "finish-first"} {
		idx.Weak = mode == "weak"
		idx.FastFronts["B"] = []string{"fb", "DIRECT"}
		second := "fb"
		if mode == "shared" {
			second = "fa"
			idx.FastFronts["B"][0] = second
			idx.Paths["B"][second] = "node:fa"
		}
		events := map[string]MediaEvent{"front:a": {To: "node:fa"}, "front:b": {To: "node:" + second}}
		budgets := map[string]MediaBudget{"front:a": {Suspect: "a", Tried: 1, Due: 12}, "front:b": {Suspect: "b", Tried: 1, Due: 12}}
		if mode == "finish-first" {
			budgets["front:b"] = MediaBudget{Suspect: "b", Due: 12}
		}
		calls := make(chan string, 2)
		barrier := make(chan struct{}, 2)
		get := func(path string) []byte {
			switch path {
			case "/proxies/A", "/proxies/B":
				s := "fa"
				if path == "/proxies/B" {
					s = second
				}
				return []byte(`{"type":"Fallback","alive":true,"all":["` + s + `","DIRECT"],"now":"` + s + `"}`)
			case "/proxies/pa", "/proxies/pb":
				s := path[len(path)-1:]
				return []byte(`{"type":"Fallback","alive":false,"all":["` + s + `"],"now":"` + s + `"}`)
			case compiler.RecoveryDelayPath("fa"), compiler.RecoveryDelayPath("fb"):
				calls <- path
				if mode == "parallel" {
					barrier <- struct{}{}
					deadline := time.Now().Add(time.Second)
					for len(barrier) < 2 && time.Now().Before(deadline) {
						time.Sleep(time.Millisecond)
					}
					if len(barrier) != 2 {
						t.Error("blocked on the other path")
					}
				}
				return []byte(`{"delay":21}`)
			}
			t.Error("unexpected controller request", path)
			return nil
		}
		changed, wake, _ := ObserveFronts(idx, FrontChecks{Parallel: mode != "serial" && mode != "finish-first"}, events, budgets, 13, get, nil)
		want := 1
		if mode == "parallel" {
			want = 2
		}
		if !changed || wake || len(calls) != want {
			t.Fatal(mode, changed, wake, len(calls))
		}
	}
}

func TestFrontHintLocalOnly(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"first", "DIRECT"}},
		FrontPools: map[string][]string{"A": {"pool"}},
		Paths:      map[string]map[string]string{"A": {"A": "front:a", "first": "node:one", "DIRECT": "DIRECT"}},
		Fronts:     map[string]string{"leaf": "A"}, Nodes: map[string]string{"leaf": "n"},
		Pools: map[string]string{"pool": "p"}, Members: map[string][]string{"p": {"n"}},
	}
	const healthy = `{"type":"Fallback","all":["first","DIRECT"],"now":"first","alive":true}`
	const auto = `{"type":"Fallback","all":["leaf"],"now":"leaf","alive":true}`
	const down = `{"alive":false,"history":[{"delay":0}]}`
	events := map[string]MediaEvent{"front:a": {To: "node:one"}}
	for _, tc := range []struct {
		front, pool, leaf string
		want              bool
	}{
		{healthy, auto, `{"alive":true}`, false},
		{healthy, auto, down, true},
		{healthy, auto, `{"alive":false}`, false},
		{healthy, strings.Replace(auto, "true", "false", 1), "", true},
		{healthy, strings.Replace(auto, `"now"`, `"fixed":"leaf","now"`, 1), down, false},
		{healthy, strings.Replace(auto, `"leaf"]`, `"other"]`, 1), down, false},
		{strings.Replace(healthy, `"now"`, `"fixed":"first","now"`, 1), auto, down, false},
		{strings.Replace(healthy, `"now":"first"`, `"now":"DIRECT"`, 1), auto, "", true},
		{"", auto, down, false},
	} {
		get := func(path string) []byte {
			switch path {
			case "/proxies/A":
				return []byte(tc.front)
			case "/proxies/pool":
				return []byte(tc.pool)
			case "/proxies/leaf":
				return []byte(tc.leaf)
			default:
				t.Fatal("unexpected read or probe", path)
				return nil
			}
		}
		if FrontHint(idx, events, get) != tc.want || events["front:a"] != (MediaEvent{To: "node:one"}) {
			t.Fatal(tc, events)
		}
	}
	deny := func(path string) []byte { t.Fatal(path); return nil }
	idx.Weak = true
	FrontHint(idx, events, deny)
	idx.Weak = false
	FrontHint(idx, nil, deny)
	idx.FrontPools["A"] = []string{"pool", "other"}
	FrontHint(idx, events, deny)
}

func TestFrontSnapshotGap(t *testing.T) {
	var samples streamSamples
	idx := compiler.ReviewIndex{}
	for _, missing := range []string{"", "{}", `{"downloadTotal":20}`, strings.Repeat(" ", 32<<10+1)} {
		samples.read(&idx, []byte(`{"connections":[],"downloadTotal":20}`), 32<<10)
		if samples.received != 21 {
			t.Fatal("complete snapshot missing")
		}
		samples.read(&idx, []byte(missing), 32<<10)
		if samples.received != 0 {
			t.Fatal("partial sample reused an old counter")
		}
	}
}

func TestFrontSerialPriority(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"REJECT", "fa"}, "B": {"fb", "DIRECT"}},
		Paths:      map[string]map[string]string{"A": {"A": "front:a", "fa": "node:fa", "REJECT": "REJECT"}, "B": {"B": "front:b", "fb": "node:fb", "DIRECT": "DIRECT"}},
		FrontPools: map[string][]string{"B": {"pool"}}, Fronts: map[string]string{"l": "B"},
		Nodes: map[string]string{"fb": "fb", "l": "land"}, Pools: map[string]string{"pool": "p"}, Members: map[string][]string{"p": {"land"}},
	}
	for _, tc := range []struct {
		now   int64
		first string
	}{{100, "confirmation"}, {113, "recovery"}} {
		events := map[string]MediaEvent{"front:a": {To: "REJECT"}, "front:b": {To: "node:fb", Recheck: "confirm"}}
		budgets := map[string]MediaBudget{"front:a": {Due: 95}, "front:b": {Due: 100, Tried: 1, Suspect: "land"}}
		var probes []string
		get := func(p string) []byte {
			switch p {
			case "/proxies/A":
				return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"REJECT"}`)
			case "/proxies/B":
				return []byte(`{"type":"Fallback","all":["fb","DIRECT"],"now":"fb","alive":true}`)
			case "/proxies/pool":
				return []byte(`{"type":"Fallback","all":["l"],"now":"l","alive":false}`)
			case compiler.RecoveryDelayPath("fa"):
				probes = append(probes, "recovery")
			case compiler.RecoveryDelayPath("fb"):
				probes = append(probes, "confirmation")
			default:
				t.Fatal(p)
			}
			return []byte(`{"delay":10}`)
		}
		ObserveFronts(idx, FrontChecks{}, events, budgets, tc.now, get, nil)
		if len(probes) == 0 || probes[0] != tc.first {
			t.Fatal(tc, probes)
		}
		if tc.now == 100 {
			if len(probes) != 1 || budgets["front:a"] != (MediaBudget{Due: 95}) {
				t.Fatal("charged deferred work", probes, budgets)
			}
			ObserveFronts(idx, FrontChecks{}, events, budgets, 101, get, nil)
			if strings.Join(probes, ",") != "confirmation,recovery" {
				t.Fatal("lost retry", probes)
			}
		}
	}
}

// A pair of short requests disappearing is only a hint. The confirmed
// path, total, and independent 204 must all agree before the front is tested.
func TestShortRequests(t *testing.T) {
	const key = "front:a"
	const active = `{"type":"Fallback","all":["REJECT","f"],"now":"f","alive":true}`
	const healthy = `{"type":"Fallback","all":["l"],"now":"l","alive":true}`
	const row = `{"id":"one","metadata":{"network":"tcp","type":"HTTP"},"upload":84,"download":0,"chains":["l","pool","svc"]}`
	const gone = `{"downloadTotal":0,"connections":[]}`
	two := row + "," + strings.Replace(row, "one", "two", 1)
	frame := func(rows string) string { return `{"downloadTotal":0,"connections":[` + rows + `]}` }
	idx := compiler.ReviewIndex{
		Nodes:  map[string]string{"l": "land", "f": "first"},
		Paths:  map[string]map[string]string{"A": {"A": key, "f": "node:first", "REJECT": "REJECT"}},
		Fronts: map[string]string{"l": "A"}, FastFronts: map[string][]string{"A": {"REJECT", "f"}},
		FrontPools: map[string][]string{"A": {"pool"}}, Pools: map[string]string{"pool": "p"}, Members: map[string][]string{"p": {"land"}},
	}
	events := map[string]MediaEvent{key: {To: "node:first"}}
	budgets := map[string]MediaBudget{}
	front, pool, flows, first, alternate := active, healthy, gone, frame(two), ""
	var probes []string
	switchOnProbe := false
	get := func(path string) []byte {
		switch path {
		case "front-burst":
			return []byte(first)
		case "front-streams":
			return []byte(flows)
		case "/proxies/A":
			return []byte(front)
		case "/proxies/pool":
			return []byte(pool)
		case "/proxies/l":
			return []byte(`{"alive":true}`)
		case "/proxies/l/delay?timeout=2000&expected=204&url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204":
			probes = append(probes, "cross")
			return []byte(alternate)
		case compiler.RecoveryDelayPath("f"):
			probes = append(probes, "front")
			if switchOnProbe {
				front = strings.Replace(active, `"now":"f"`, `"now":"REJECT"`, 1)
			}
			return []byte(`{"delay":42}`)
		default:
			t.Fatal("unexpected request", path)
		}
		return nil
	}
	arm := func() bool { return NoteBurst(idx, events, budgets, 100, get) }
	run := func(at int64) bool {
		_, follow, _ := ObserveFronts(idx, FrontChecks{ShortRequests: true}, events, budgets, at, get, nil)
		return follow
	}
	for _, f := range []string{"", gone, "{", frame(row), frame(row + "," + row), frame(strings.Replace(two, "HTTP", "Inner", 1)), frame(strings.Replace(two, "tcp", "udp", 1)),
		frame(strings.Replace(two, `"download":0,`, "", 1)), frame(strings.Replace(two, `"download":0`, `"download":null`, 1)),
		frame(strings.Replace(two, "pool", "other", 1)), frame(strings.Replace(two, `"download":0`, `"download":422`, 1)),
		frame(strings.Replace(two, `"upload":84`, `"upload":16384`, 1)), strings.Replace(frame(two), `"downloadTotal":0,`, "", 1),
		strings.Replace(frame(two), `"downloadTotal":0`, `"downloadTotal":-1`, 1), strings.Repeat(" ", 32<<10) + frame(two)} {
		first = f
		if arm() || len(budgets) != 0 {
			t.Fatal("unqualified requests", len(f))
		}
	}
	first = frame(two)
	idx.Weak = true
	if arm() {
		t.Fatal("weak")
	}
	idx.Weak = false
	pool = strings.Replace(healthy, `"now"`, `"fixed":"l","now"`, 1)
	if arm() {
		t.Fatal("pinned landing")
	}
	pool = healthy
	front = strings.Replace(active, `"now"`, `"fixed":"f","now"`, 1)
	if arm() {
		t.Fatal("pinned front")
	}
	front = active
	budgets[key] = MediaBudget{Tried: 2, Due: 142}
	if arm() || budgets[key].Due != 142 {
		t.Fatal("replaced a recovery")
	}
	clear(budgets)
	for _, response := range []string{"{", "", `{"connections":[]}`, `{"downloadTotal":0}`, strings.Replace(gone, ":0", ":1", 1)} {
		if !arm() {
			t.Fatal("missed short requests")
		}
		flows = response
		run(104)
		run(109)
		if len(budgets) > 0 || events[key].Recheck != "" || len(probes) > 0 {
			t.Fatal("reply, reset or incomplete data should cancel", response)
		}
	}
	flows = gone
	if !arm() {
		t.Fatal("missed short requests")
	}
	run(131)
	if len(probes) != 0 || len(budgets) != 0 {
		t.Fatal("expired")
	}
	if !arm() {
		t.Fatal("missed short requests")
	}
	run(104)
	if events[key].Recheck != "pending" || run(107) || len(probes) != 0 {
		t.Fatal("early check", budgets)
	}
	flows = strings.Replace(gone, ":0", ":1", 1)
	run(109)
	if len(probes) != 0 || len(budgets) != 0 {
		t.Fatal("late response")
	}
	for _, loss := range []string{"pinned", "unreadable", "lost-headroom"} {
		flows = gone
		if !arm() {
			t.Fatal("missed burst")
		}
		run(104)
		if loss == "pinned" {
			front = strings.Replace(active, `"now"`, `"fixed":"f","now"`, 1)
		}
		if loss == "unreadable" {
			pool = "{"
		}
		changed, wake, _ := ObserveFronts(idx, FrontChecks{ShortRequests: loss != "lost-headroom"}, events, budgets, 109, get, nil)
		if !changed || wake || len(probes) > 0 || len(budgets) > 0 || events[key].Recheck != "" {
			t.Fatal("sample survived loss of authority", loss, events, budgets, probes)
		}
		pool, front = healthy, active
	}
	// A slow connection may still exist at the second sample and close
	// just before the third. Progress or a different request cancels it.
	for _, changed := range []string{
		strings.Replace(two, `"upload":84`, `"upload":85`, 1),
		strings.Replace(two, "one", "other", 1), row,
		strings.Replace(two, `"download":0,`, "", 1),
		strings.Replace(two, `"download":0`, `"download":null`, 1),
		strings.ReplaceAll(two, `"upload":84`, `"upload":16384`),
		strings.ReplaceAll(two, `"download":0`, `"download":1`),
		strings.ReplaceAll(two, `"upload":84,`, ""),
		strings.ReplaceAll(two, `"id":`, `"missing_id":`),
		strings.ReplaceAll(two, `"network":"tcp",`, ""),
		strings.ReplaceAll(two, `"type":"HTTP"`, `"type":""`),
	} {
		if !arm() {
			t.Fatal("missed burst")
		}
		flows = frame(changed)
		run(104)
		if budgets[key].Quiet != 0 || events[key].Recheck != "" {
			t.Fatal("changed or incomplete rows inherited deadline", changed)
		}
		flows = gone
		run(109)
		if len(budgets) > 0 || len(probes) > 0 {
			t.Fatal("progress caused a probe")
		}
	}
	flows = frame(two)
	alternate = `{"delay":32}`
	if !arm() {
		t.Fatal("missed short requests")
	}
	run(104)
	if events[key].Recheck != "pending" || budgets[key].Quiet == 0 {
		t.Fatal("lost unanswered pair")
	}
	flows = `{"downloadTotal":0,"connections":null}`
	run(108)
	run(110)
	if strings.Join(probes, ",") != "cross" || len(budgets) != 0 || events[key].Recheck != "" {
		t.Fatal("good alternate blamed route", events, budgets, probes)
	}
	probes = nil
	flows = frame(two)
	if !arm() {
		t.Fatal("late sample was not armed")
	}
	run(107)
	if budgets[key].Due != 108 || len(probes) != 0 {
		t.Fatal("must wait for fresh evidence and eight seconds", budgets, probes)
	}
	run(108)
	if strings.Join(probes, ",") != "cross" || len(budgets) != 0 {
		t.Fatal("late sample took an extra tick", budgets, probes)
	}
	flows = gone
	probes = nil
	alternate = ""
	if !arm() {
		t.Fatal("missed short requests")
	}
	run(104)
	if !run(108) || strings.Join(probes, ",") != "cross" || events[key].Recheck != "confirm" {
		t.Fatal(events, budgets, probes)
	}
	pool = strings.Replace(healthy, "true", "false", 1)
	run(111)
	run(120)
	if budgets[key].Due != 201 || budgets[key].Quiet != 0 || events[key].Recheck != "landing" {
		t.Fatal("cooldown lost", events, budgets, probes)
	}
	pool = healthy
	run(121)
	if strings.Join(probes, ",") != "cross,front" || events[key].To != "node:first" || len(budgets) > 0 {
		t.Fatal(events, budgets, probes)
	}
	probes = nil
	switchOnProbe = true
	if !arm() {
		t.Fatal("missed handoff")
	}
	run(104)
	run(108)
	before := time.Now().Unix()
	if !run(111) {
		t.Fatal("undetected selection change")
	}
	handoff := budgets[key]
	if handoff.Switch != "REJECT" || handoff.Due < before+7 || handoff.Due > time.Now().Unix()+7 {
		t.Fatal("unexpected deadline", handoff)
	}
	run(handoff.Due - 4)
	run(handoff.Due - 1)
	if len(probes) != 2 || budgets[key].Due != handoff.Due || budgets[key].Switch != "" {
		t.Fatal("restarted retry delay", probes, budgets)
	}
	run(handoff.Due)
	if strings.Join(probes, ",") != "cross,front,front" || budgets[key].Tried != 1 || budgets[key].Due != handoff.Due+6 {
		t.Fatal("wrong retry budget", probes, budgets)
	}
}

func TestShortRequestsMixedReply(t *testing.T) {
	idx := compiler.ReviewIndex{
		Nodes: map[string]string{"l": "left", "r": "right", "x": "x", "y": "y"},
		Paths: map[string]map[string]string{
			"A": {"A": "front:a", "x": "node:x", "REJECT": "REJECT"},
			"B": {"B": "front:b", "y": "node:y", "DIRECT": "DIRECT"},
		},
		Fronts: map[string]string{"l": "A", "r": "B"}, FastFronts: map[string][]string{"A": {"REJECT", "x"}, "B": {"y", "DIRECT"}},
		FrontPools: map[string][]string{"A": {"P"}, "B": {"Q"}}, Pools: map[string]string{"P": "p", "Q": "q"},
		Members: map[string][]string{"p": {"left"}, "q": {"right"}},
	}
	const left = `{"id":"a1","metadata":{"network":"tcp","type":"HTTP"},"chains":["l","P"],"upload":98,"download":0}`
	const right = `{"id":"b1","metadata":{"network":"tcp","type":"HTTP"},"chains":["r","Q"],"upload":98,"download":0}`
	a := left + "," + strings.Replace(left, "a1", "a2", 1)
	b := right + "," + strings.Replace(right, "b1", "b2", 1)
	frame := func(total, rows string) string {
		return `{"downloadTotal":` + total + `,"connections":[` + rows + `]}`
	}
	both := frame("196", a+","+b)
	early, fresh, repeat := both, frame("490", b), frame("490", "")
	var tails, probes int
	get := func(path string) []byte {
		switch path {
		case "front-burst":
			return []byte(early)
		case "front-burst-end":
			tails++
			return []byte(fresh)
		case "front-streams":
			return []byte(repeat)
		case "/proxies/A":
			return []byte(`{"type":"Fallback","all":["REJECT","x"],"now":"x","alive":true}`)
		case "/proxies/B":
			return []byte(`{"type":"Fallback","all":["y","DIRECT"],"now":"y","alive":true}`)
		case "/proxies/P":
			return []byte(`{"type":"Fallback","all":["l"],"now":"l","alive":true}`)
		case "/proxies/Q":
			return []byte(`{"type":"Fallback","all":["r"],"now":"r","alive":true}`)
		case "/proxies/l", "/proxies/r":
			return []byte(`{"alive":true}`)
		case "/proxies/r/delay?timeout=2000&expected=204&url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204":
			probes++
			return []byte(`{"delay":33}`)
		}
		t.Fatal("unexpected request", path)
		return nil
	}
	events := map[string]MediaEvent{"front:a": {To: "node:x"}, "front:b": {To: "node:y"}}
	budgets := map[string]MediaBudget{}
	arm := func() bool {
		clear(budgets)
		tails = 0
		return NoteBurst(idx, events, budgets, 100, get)
	}
	for _, cancel := range []bool{true, false} {
		if !arm() || tails != 1 || len(budgets) != 1 {
			t.Fatal("expected one fresh observation", tails, budgets)
		}
		q := budgets["front:b"]
		if q.Quiet != 491 || q.Seen <= 100 || q.Due != q.Seen+3 || probes != 0 {
			t.Fatal("reused the old clock or probed", q, probes)
		}
		check := func(offset int64) {
			ObserveFronts(idx, FrontChecks{ShortRequests: true}, events, budgets, q.Seen+offset, get, nil)
		}
		check(3)
		check(7)
		if probes != 0 || events["front:a"].Recheck != "" || events["front:b"].Recheck != "pending" {
			t.Fatal("early request or wrong path", events, probes)
		}
		if cancel {
			repeat = frame("491", "")
		}
		check(8)
		if (probes == 0) != cancel || probes > 1 || len(budgets) != 0 || events["front:b"].Recheck != "" {
			t.Fatal("new progress or cross-check", probes, budgets, events)
		}
		repeat = frame("490", "")
	}
	for _, fresh = range []string{"", "{", `{"downloadTotal":490}`, frame("1", b), frame("490", ""), frame("490", a+","+b),
		frame("490", right), frame("490", strings.Replace(b, "b1", "b3", 1)),
		frame("490", strings.Replace(b, "98", "99", 1)), strings.Repeat(" ", 16<<10) + frame("490", b)} {
		if arm() || len(budgets) != 0 || tails != 1 {
			t.Fatal("retained ambiguous progress", len(fresh), budgets)
		}
	}
	fresh = frame("490", a)
	if !arm() || len(budgets) != 1 || budgets["front:a"].Quiet != 491 || tails != 1 {
		t.Fatal("order dependent", budgets)
	}
	for _, fresh = range []string{both, frame("196", "")} {
		if !arm() || tails != 1 || len(budgets) != 2 || budgets["front:a"].Seen != 100 || budgets["front:b"].Quiet != 197 {
			t.Fatal("lost the original simultaneous outage", budgets)
		}
	}
	early = strings.Repeat(" ", 16<<10) + both
	if !arm() || tails != 0 || len(budgets) != 2 {
		t.Fatal("exceeded shared snapshot limit", tails)
	}
	early = frame("196", b)
	if !arm() || tails != 0 || len(budgets) != 1 || probes != 1 {
		t.Fatal("extra read or extra check", tails, probes)
	}
}

func TestFrontStaleDirect(t *testing.T) {
	const key = "front:b"
	const group = `{"type":"Fallback","all":["m","DIRECT"],"now":"m","alive":true}`
	const pool = `{"type":"Fallback","all":["l"],"now":"l","alive":true}`
	const offline = `{"type":"Vmess","alive":false,"history":[{"delay":0}]}`
	const backup = `{"type":"Direct","alive":false,"history":[{"delay":0}]}`
	const live = `{"type":"Vmess","alive":true,"history":[{"delay":111}]}`
	idx := compiler.ReviewIndex{
		Nodes:  map[string]string{"l": "land", "m": "first"},
		Paths:  map[string]map[string]string{"G": {"G": key, "m": "node:first", "DIRECT": "DIRECT"}},
		Fronts: map[string]string{"l": "G"}, FastFronts: map[string][]string{"G": {"m", "DIRECT"}},
		FrontPools: map[string][]string{"G": {"L"}}, Pools: map[string]string{"L": "p"}, Members: map[string][]string{"p": {"land"}},
	}
	var current, selected, primary, direct string
	var queries []string
	var events map[string]MediaEvent
	var budgets map[string]MediaBudget
	checks := FrontChecks{ShortRequests: true}
	reset := func() {
		current, selected, primary, direct = group, pool, offline, backup
		events = map[string]MediaEvent{key: {To: "node:first"}}
		budgets = map[string]MediaBudget{}
		queries = nil
		idx.Weak = false
		checks = FrontChecks{ShortRequests: true}
	}
	repair := false
	get := func(path string) []byte {
		switch path {
		case "/proxies/G":
			return []byte(current)
		case "/proxies/L":
			return []byte(selected)
		case "/proxies/m":
			return []byte(primary)
		case "/proxies/DIRECT":
			return []byte(direct)
		case "/proxies/l":
			return []byte(offline)
		case "/proxies/A":
			return []byte(`{"type":"Fallback","all":["REJECT","a"],"now":"REJECT"}`)
		case compiler.RecoveryDelayPath("a"):
			queries = append(queries, "other")
		case compiler.RecoveryDelayPath("L"):
			queries = append(queries, "landing")
			return []byte(`{"delay":42}`)
		case compiler.RecoveryDelayPath("DIRECT"):
			queries = append(queries, "backup")
			if repair {
				current = strings.Replace(group, `"now":"m"`, `"now":"DIRECT"`, 1)
				return []byte(`{"delay":17}`)
			}
		case compiler.RecoveryDelayPath("m"):
			queries = append(queries, "primary")
		default:
			if !strings.HasPrefix(path, "/proxies/l/delay?") {
				t.Fatal("unexpected operation", path)
			}
			queries = append(queries, "cross")
		}
		return nil
	}
	step := func(at int64) bool {
		_, more, _ := ObserveFronts(idx, checks, events, budgets, at, get, nil)
		return more
	}
	fail := func() {
		step(100)
		if !step(103) || !step(106) || strings.Join(queries, ",") != "cross,primary" {
			t.Fatal("primary failure without fresh handoff", queries, budgets)
		}
	}
	reset()
	fail()
	repair = true
	if !step(111) || strings.Join(queries, ",") != "cross,primary,backup" {
		t.Fatal("stale backup not verified", queries, budgets)
	}
	repair = false
	step(112)
	if events[key].To != "DIRECT" || budgets[key].Due < 118 {
		t.Fatal("missed actual switch", events, budgets)
	}
	// Both members really are down. No forced choice, no repeated work
	// before the deadline. The primary can recover without changing Now.
	reset()
	fail()
	step(110)
	if current != group || budgets[key].Blocked != "land" || budgets[key].Due != 116 {
		t.Fatal("unverified selection", current, budgets)
	}
	step(115)
	if len(queries) != 3 {
		t.Fatal("retry too early", queries)
	}
	if !step(116) || strings.Join(queries, ",") != "cross,primary,backup,primary" || budgets[key].Due != 128 {
		t.Fatal("primary retry", queries, budgets)
	}
	step(127)
	step(128)
	if len(queries) != 5 || queries[4] != "backup" || budgets[key].Due != 134 {
		t.Fatal("backup retry", queries, budgets)
	}
	step(133)
	if len(queries) != 5 {
		t.Fatal("did not wait for the next primary check", queries)
	}
	step(134)
	// Both members are unavailable. Two bounded extra pairs cover the
	// previous 66s gap and two more fill the first 96s gap. The same
	// backup remains due at +90s and primary at +186s.
	for i, at := range []int64{152, 158, 176, 182, 200, 220, 240, 258, 278, 296} {
		step(at - 1)
		if len(queries) != 6+i || budgets[key].Due != at {
			t.Fatal("premature retry", at, queries, budgets)
		}
		step(at)
		if len(queries) != 7+i || queries[6+i] != []string{"backup", "primary"}[i%2] {
			t.Fatal("wrong target or budget", at, queries, budgets)
		}
	}
	if budgets[key].Due != 392 {
		t.Fatal("changed long-term retry cost", queries, budgets)
	}
	primary = live
	step(297)
	if budgets[key].Blocked != "" || len(queries) != 16 || events[key].To != "node:first" {
		t.Fatal("recovery or unexpected traffic", budgets, events, queries)
	}
	reset()
	checks.Parallel = true
	fail()
	step(111)
	if len(queries) != 3 || queries[2] != "backup" {
		t.Fatal("spare capacity changed the policy", queries)
	}
	checks = FrontChecks{}
	step(118)
	step(123)
	if len(queries) != 3 || budgets[key].Blocked != "" || budgets[key].Due < 196 {
		t.Fatal("lost headroom continued the extra checks", queries)
	}
	// The bounded extra retries must also stop late in a long outage.
	// A fresh worker can see more memory a moment later. It must not
	// start another pair of cross-checks or spend the old direct slot.
	for _, tried := range []int{3, 6, 9, 10, 11, 12, 13} {
		reset()
		budgets[key] = MediaBudget{Due: 220, Tried: tried, Blocked: "land"}
		events[key] = MediaEvent{To: "node:first", Recheck: "unconfirmed"}
		checks = FrontChecks{}
		step(219)
		checks.ShortRequests = true
		step(220)
		step(255)
		if len(queries) != 0 || budgets[key].Blocked != "" || budgets[key].Due < 309 || current != group {
			t.Fatal("late retry was not disarmed", tried, queries, budgets)
		}
	}
	// A failed front already in backoff must not repeatedly take the
	// serial slot needed to complete the other front's first switch.
	reset()
	fail()
	idx.FastFronts["A"] = []string{"REJECT", "a"}
	idx.Paths["A"] = map[string]string{"A": "front:a", "a": "node:a", "REJECT": "REJECT"}
	events["front:a"] = MediaEvent{To: "REJECT"}
	budgets["front:a"] = MediaBudget{Due: 106}
	step(110)
	if strings.Join(queries, ",") != "cross,primary,backup" || budgets["front:a"].Tried != 0 {
		t.Fatal("other retry took the first recovery slot", queries, budgets)
	}
	step(111)
	if len(queries) != 4 || queries[3] != "other" {
		t.Fatal("deferred retry lost", queries, budgets)
	}
	delete(idx.FastFronts, "A")
	delete(idx.Paths, "A")
	for _, tc := range []string{"pinned", "pool", "member", "direct-ok", "unknown", "wrong-type", "history", "missing", "missing-delay", "null-delay", "reordered", "expired", "weak", "low"} {
		reset()
		fail()
		at := int64(110)
		switch tc {
		case "pinned":
			current = strings.Replace(group, `"now":`, `"fixed":"m","now":`, 1)
		case "pool":
			selected = strings.Replace(pool, `"now":`, `"fixed":"l","now":`, 1)
		case "member":
			primary = live
		case "direct-ok":
			direct = strings.Replace(backup, "false", "true", 1)
		case "unknown":
			direct = `{"type":"Direct","history":[{"delay":0}]}`
		case "wrong-type":
			direct = offline
		case "history":
			direct = `{"type":"Direct","alive":false,"history":[{"delay":100}]}`
		case "missing":
			primary = "{"
		case "missing-delay":
			primary = `{"type":"Vmess","alive":false,"history":[{}]}`
		case "null-delay":
			direct = `{"type":"Direct","alive":false,"history":[{"delay":null}]}`
		case "reordered":
			current = strings.Replace(group, `"m","DIRECT"`, `"DIRECT","m"`, 1)
		case "expired":
			at = 119
		case "weak":
			idx.Weak = true
		case "low":
			checks = FrontChecks{}
		}
		step(at)
		if len(queries) != 2 {
			t.Fatal("unverified backup", tc, queries)
		}
	}
	for _, order := range [][]string{{"REJECT", "m"}, {"m", "standard"}, {"m", "m2", "DIRECT"}, {"m", "REJECT"}} {
		idx.FastFronts["G"] = order
		if directTail(&idx, "G") {
			t.Fatal("policy did not authorize this backup", order)
		}
	}
}

func TestFrontReopenAfterReject(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"REJECT", "fa"}, "B": {"fb", "DIRECT"}},
		Paths:      map[string]map[string]string{"A": {"A": "front:a", "fa": "node:fa", "REJECT": "REJECT"}, "B": {"B": "front:b", "fb": "node:fb", "DIRECT": "DIRECT"}},
		FrontPools: map[string][]string{"A": {"pa"}, "B": {"pb"}}, Fronts: map[string]string{"la": "A", "lb": "B"},
		Nodes: map[string]string{"fa": "fa", "fb": "fb", "la": "na", "lb": "nb"}, Pools: map[string]string{"pa": "x", "pb": "y"}, Members: map[string][]string{"x": {"na"}, "y": {"nb"}},
	}
	for _, mode := range []string{"ready", "pinned", "unknown", "members", "healthy", "low", "confirmed", "fallback", "fixed-front"} {
		t.Run(mode, func(t *testing.T) {
			ev := map[string]MediaEvent{"front:a": {To: "REJECT"}, "front:b": {To: "node:fb", Recheck: "pending"}}
			b := map[string]MediaBudget{"front:b": {Suspect: "nb", Due: 99}}
			if mode == "confirmed" {
				ev["front:b"] = MediaEvent{To: "node:fb", Recheck: "confirm"}
				b["front:b"] = MediaBudget{Suspect: "nb", Due: 99, Tried: 1}
			}
			if mode == "fallback" {
				ev["front:a"] = MediaEvent{To: "DIRECT"}
			}
			var probes []string
			get := func(p string) []byte {
				switch p {
				case "/proxies/A":
					if mode == "fixed-front" {
						return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"fa","alive":true,"fixed":"fa"}`)
					}
					return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"fa","alive":true}`)
				case "/proxies/B":
					return []byte(`{"type":"Fallback","all":["fb","DIRECT"],"now":"fb","alive":true}`)
				case "/proxies/pa":
					pool := `{"type":"URLTest","all":["la"],"now":"la","alive":false}`
					switch mode {
					case "pinned":
						pool = strings.Replace(pool, `"now"`, `"fixed":"la","now"`, 1)
					case "unknown":
						pool = strings.Replace(pool, "false", "null", 1)
					case "members":
						pool = strings.Replace(pool, `["la"]`, `["la","unknown"]`, 1)
					case "healthy":
						pool = strings.Replace(pool, "false", "true", 1)
					}
					return []byte(pool)
				case "/proxies/pb":
					return []byte(`{"type":"Fallback","all":["lb"],"now":"lb","alive":false}`)
				case compiler.RecoveryDelayPath("pa"):
					probes = append(probes, "landing")
				case compiler.RecoveryDelayPath("fb"):
					probes = append(probes, "confirm")
				default:
					if !strings.HasPrefix(p, "/proxies/lb/delay?") {
						t.Fatal("unexpected request", p)
					}
					probes = append(probes, "cross")
				}
				return []byte(`{"delay":31}`)
			}
			ObserveFronts(idx, FrontChecks{ShortRequests: mode != "low"}, ev, b, 100, get, nil)
			want := "cross"
			switch mode {
			case "ready":
				want = "landing,cross"
			case "confirmed":
				want = "confirm"
			}
			if strings.Join(probes, ",") != want {
				t.Fatalf("wanted %s, got %v", want, probes)
			}
			if mode != "fixed-front" && (b["front:a"].Pending == 0) != (mode == "ready") {
				t.Fatal("wrong budget", b)
			}
		})
	}
}

func TestFrontLongReject(t *testing.T) {
	const status = `{"type":"Fallback","all":["REJECT","a"],"now":"REJECT"}`
	for _, tc := range []struct {
		name, choice string
		weak, extra  bool
		pools        []string
		due          []int64
	}{
		{"reject", "REJECT", false, true, []string{"pool"}, []int64{0, 6, 18, 42, 58, 74, 90, 122, 154, 186, 282}},
		{"no sampling", "REJECT", false, false, []string{"pool"}, []int64{0, 6, 18, 42, 90, 186, 282}},
		{"weak", "REJECT", true, true, []string{"pool"}, []int64{0, 12, 36, 84, 180, 300}},
		{"shared", "REJECT", false, true, []string{"one", "two"}, []int64{0, 6, 18, 42, 90, 186, 282}},
		{"usable", "DIRECT", false, true, []string{"pool"}, []int64{0, 6, 18, 42, 90, 186, 282}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			order, selected := []string{"REJECT", "a"}, status
			if tc.choice == "DIRECT" {
				order = []string{"a", "DIRECT"}
				selected = `{"type":"Fallback","all":["a","DIRECT"],"now":"DIRECT","alive":true}`
			}
			idx := compiler.ReviewIndex{
				Weak:       tc.weak,
				FastFronts: map[string][]string{"A": order},
				FrontPools: map[string][]string{"A": tc.pools},
				Paths:      map[string]map[string]string{"A": {"A": "front:a", "a": "node:a", tc.choice: tc.choice}},
			}
			calls := 0
			get := func(path string) []byte {
				switch path {
				case "/proxies/A":
					return []byte(selected)
				case compiler.RecoveryDelayPath("a"):
					calls++
				default:
					t.Fatal(path)
				}
				return nil
			}
			events := map[string]MediaEvent{"front:a": {To: tc.choice}}
			budgets := map[string]MediaBudget{"front:a": {Due: 100}}
			for i, at := range tc.due {
				step := func(now int64) {
					ObserveFronts(idx, FrontChecks{ShortRequests: tc.extra}, events, budgets, now, get, nil)
				}
				step(at + 99)
				if calls != i || budgets["front:a"].Due != at+100 {
					t.Fatal("unexpected wait", at, calls, budgets)
				}
				step(at + 100)
				if calls != i+1 || events["front:a"].To != tc.choice {
					t.Fatal("wrong retry", at, calls, events)
				}
			}
		})
	}
}

func TestFrontRejectLosesHeadroom(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"REJECT", "a"}},
		FrontPools: map[string][]string{"A": {"L"}},
		Paths:      map[string]map[string]string{"A": {"A": "front:a", "a": "node:a", "REJECT": "REJECT"}},
	}
	for _, drop := range []int64{158, 174, 190, 222, 254} {
		events := map[string]MediaEvent{"front:a": {To: "REJECT"}}
		budgets := map[string]MediaBudget{"front:a": {Due: 142, Tried: 3}}
		var now int64
		var calls []int64
		get := func(path string) []byte {
			switch path {
			case "/proxies/A":
				return []byte(`{"type":"Fallback","all":["REJECT","a"],"now":"REJECT"}`)
			case compiler.RecoveryDelayPath("a"):
				calls = append(calls, now)
			default:
				t.Fatal(path)
			}
			return nil
		}
		for _, now = range []int64{142, 158, 174, 189, 190, 206, 222, 254, 285, 286} {
			ObserveFronts(idx, FrontChecks{ShortRequests: now != drop}, events, budgets, now, get, nil)
		}
		want := []int64{142, 190, 286}
		switch drop {
		case 174:
			want = []int64{142, 158, 190, 286}
		case 190, 222:
			want = []int64{142, 158, 174, 190, 286}
		case 254:
			want = []int64{142, 158, 174, 190, 222, 286}
		}
		if !slices.Equal(calls, want) || budgets["front:a"].Seen != 0 {
			t.Fatal(drop, calls, budgets)
		}
	}
}

func TestFrontSerialDeadline(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"a", "DIRECT"}},
		FrontPools: map[string][]string{"A": {"pool"}},
		Paths:      map[string]map[string]string{"A": {"A": "front:a", "a": "node:a", "DIRECT": "DIRECT"}},
	}
	old := MediaEvent{To: "DIRECT"}
	for _, landing := range []bool{false, true} {
		to := "DIRECT"
		if landing {
			to = "node:a"
		}
		next := MediaEvent{To: to}
		budgets := map[string]MediaBudget{"front:a": {Due: 100}}
		round := frontRound{exhausted: true}
		tested := map[string]bool{}
		get := func(path string) []byte { t.Fatal("spent serial budget", path); return nil }
		frontWork(&idx, "A", "front:a", to, old, budgets, 101, tested, get, &next, &round)
		b := budgets["front:a"]
		if !round.deferProbe || len(tested) > 0 || b.Tried != 0 || (landing && b.Pending != 1) || (!landing && b.Due != 100) {
			t.Fatal(landing, b, round)
		}
	}
}

func TestFrontSwitchDeadline(t *testing.T) {
	idx := compiler.ReviewIndex{FastFronts: map[string][]string{"A": {"a", "DIRECT"}}, Paths: map[string]map[string]string{"A": {"A": "front:a", "a": "node:a", "DIRECT": "DIRECT"}}}
	for _, tc := range []struct {
		saved     string
		due, want int64
	}{
		{"DIRECT", 103, 103}, {"DIRECT", 100, 101}, {"DIRECT", 87, 106}, {"DIRECT", 108, 106}, {"REJECT", 103, 106}, {"", 103, 106},
	} {
		b := map[string]MediaBudget{"front:a": {Switch: tc.saved, Due: tc.due}}
		next := MediaEvent{To: "DIRECT"}
		frontWork(&idx, "A", "front:a", "DIRECT", MediaEvent{To: "node:a"}, b, 100, map[string]bool{}, nil, &next, &frontRound{})
		if b["front:a"] != (MediaBudget{Due: tc.want}) {
			t.Fatal(tc, b)
		}
	}
}

// If two fronts recover together, the empty (previously rejected)
// path must not use up the single DNS read before a fallback path.
func TestFrontDNSSimultaneousRecovery(t *testing.T) {
	idx := compiler.ReviewIndex{
		Nodes:      map[string]string{"relay": "n"},
		Fronts:     map[string]string{"relay": "B"},
		FastFronts: map[string][]string{"A": {"REJECT", "first"}, "B": {"second", "DIRECT"}},
		Paths: map[string]map[string]string{
			"A": {"A": "front:a", "first": "node:n1", "REJECT": "REJECT"},
			"B": {"B": "front:b", "second": "node:n2", "DIRECT": "DIRECT"},
		},
	}
	id := testConnectionID(1)
	rows := `{"connections":[{"id":"` + id + `","start":"1970-01-01T00:01:35Z","metadata":{"network":"tcp","type":"Inner","destinationIP":"1.1.1.1","destinationPort":"443"},"chains":["relay","pool","Exit-extra"],"upload":1,"download":8}]}`
	for _, pin := range []bool{false, true} {
		reads, closed := 0, 0
		get := func(path string) []byte {
			switch path {
			case "/proxies/A":
				return []byte(`{"type":"Fallback","alive":true,"now":"first","all":["REJECT","first"]}`)
			case "/proxies/B":
				if pin && reads > 0 {
					return []byte(`{"type":"Fallback","alive":true,"now":"second","fixed":"second","all":["second","DIRECT"]}`)
				}
				return []byte(`{"type":"Fallback","alive":true,"now":"second","all":["second","DIRECT"]}`)
			case "/connections":
				reads++
				return []byte(rows)
			}
			t.Fatal(path)
			return nil
		}
		state := map[string]MediaEvent{"front:a": {To: "REJECT"}, "front:b": {To: "DIRECT"}}
		ObserveFronts(idx, FrontChecks{ShortRequests: true}, state, nil, 100, get, func(got string) bool {
			if pin || got != id {
				t.Fatal("invalid DNS refresh", got)
			}
			closed++
			return true
		})
		if reads != 1 || !pin && (closed != 1 || state["front:b"].Retry) {
			t.Fatal("wrong DNS budget", reads, closed, state)
		}
	}
}

func TestFrontDNSSharedLimit(t *testing.T) {
	idx := compiler.ReviewIndex{
		Nodes:      map[string]string{"r1": "one", "r2": "two"},
		Fronts:     map[string]string{"r1": "A", "r2": "B"},
		FastFronts: map[string][]string{"A": {"f", "DIRECT"}, "B": {"f", "DIRECT"}},
		Paths: map[string]map[string]string{
			"A": {"A": "front:a", "f": "node:f", "DIRECT": "DIRECT"},
			"B": {"B": "front:b", "f": "node:f", "DIRECT": "DIRECT"},
		},
	}
	var rows []string
	for i, name := range []string{"r1", "r2", "r1", "r2", "r1", "r2"} {
		id := testConnectionID(i + 1)
		rows = append(rows, `{"id":"`+id+`","start":"1970-01-01T00:01:35Z","metadata":{"network":"tcp","type":"Inner","destinationIP":"1.1.1.1","destinationPort":"443"},"chains":["`+name+`","pool"],"upload":1,"download":8}`)
	}
	reads, closed := 0, map[string]bool{}
	get := func(path string) []byte {
		if path == "/connections" {
			reads++
			return []byte(`{"connections":[` + strings.Join(rows, ",") + `]}`)
		}
		return []byte(`{"type":"Fallback","alive":true,"now":"f","all":["f","DIRECT"]}`)
	}
	state := map[string]MediaEvent{"front:a": {To: "DIRECT"}, "front:b": {To: "DIRECT"}}
	ObserveFronts(idx, FrontChecks{}, state, nil, 100, get, func(id string) bool {
		if closed[id] {
			t.Fatal("duplicate close")
		}
		closed[id] = true
		return true
	})
	if reads != 1 || len(closed) != 4 || state["front:a"].Retry == state["front:b"].Retry {
		t.Fatal("DNS budget or outstanding work", reads, len(closed), state)
	}
}

// When the bypass is already working, refreshing its landing should
// not take the only serial slot from another, due, rejected front.
func TestFrontDueRejectBeforeBypassRefresh(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"REJECT", "fa"}, "B": {"fb", "DIRECT"}},
		Paths: map[string]map[string]string{
			"A": {"A": "front:a", "fa": "node:fa", "REJECT": "REJECT"},
			"B": {"B": "front:b", "fb": "node:fb", "DIRECT": "DIRECT"},
		},
		FrontPools: map[string][]string{"A": {"pa"}, "B": {"pb"}},
		Nodes:      map[string]string{"fa": "fa", "fb": "fb"},
	}
	for i := 0; i < 41; i++ {
		ev := map[string]MediaEvent{"front:a": {To: "REJECT"}, "front:b": {To: "DIRECT"}}
		b := map[string]MediaBudget{"front:a": {Tried: 1, Due: 123}, "front:b": {Tried: 1, Due: 124}}
		var probes []string
		get := func(p string) []byte {
			switch p {
			case "/proxies/A":
				return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"fa","alive":true}`)
			case "/proxies/B":
				return []byte(`{"type":"Fallback","all":["fb","DIRECT"],"now":"fb","alive":true}`)
			case compiler.RecoveryDelayPath("pa"):
				probes = append(probes, "pa")
				if i == 40 {
					time.Sleep(1050 * time.Millisecond)
				}
			case compiler.RecoveryDelayPath("pb"):
				probes = append(probes, "pb")
			default:
				t.Fatal(p)
			}
			return []byte(`{"delay":20}`)
		}
		_, again, resumed := ObserveFronts(idx, FrontChecks{ShortRequests: true}, ev, b, 100, get, nil)
		if i == 40 {
			if strings.Join(probes, ",") != "pa" || !again || !resumed || b["front:b"].Pending != 1 {
				t.Fatal("no bounded handoff for deferred peer", again, resumed, b)
			}
			continue
		}
		if strings.Join(probes, ",") != "pa,pb" || ev["front:a"].To != "node:fa" || ev["front:b"].To != "node:fb" {
			t.Fatal("wrong order or unexpected selection", probes, ev)
		}
	}
	for _, mode := range []string{"due", "due-now", "first-due", "early", "pinned", "member-differs", "bypass-fixed", "direct-still-selected", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			for i := 0; i < 64; i++ {
				ev := map[string]MediaEvent{"front:a": {To: "REJECT"}, "front:b": {To: "DIRECT"}}
				due := int64(98)
				if mode == "early" {
					due = 101
				}
				if mode == "due-now" {
					due = 100
				}
				prior := 1
				if mode == "first-due" {
					prior = 0
				}
				b := map[string]MediaBudget{"front:a": {Tried: prior, Due: due}, "front:b": {Tried: 1, Due: 103}}
				var probes []string
				get := func(p string) []byte {
					switch p {
					case "/proxies/A":
						switch mode {
						case "pinned":
							return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"REJECT","fixed":"REJECT"}`)
						case "member-differs":
							return []byte(`{"type":"Fallback","all":["REJECT","other"],"now":"REJECT"}`)
						case "unknown":
							return nil
						}
						return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"REJECT"}`)
					case "/proxies/B":
						switch mode {
						case "bypass-fixed":
							return []byte(`{"type":"Fallback","all":["fb","DIRECT"],"now":"fb","fixed":"fb","alive":true}`)
						case "direct-still-selected":
							return []byte(`{"type":"Fallback","all":["fb","DIRECT"],"now":"DIRECT","alive":true}`)
						}
						return []byte(`{"type":"Fallback","all":["fb","DIRECT"],"now":"fb","alive":true}`)
					case compiler.RecoveryDelayPath("fa"):
						probes = append(probes, "retry")
					case compiler.RecoveryDelayPath("pb"):
						probes = append(probes, "refresh")
					default:
						t.Fatal(p)
					}
					return []byte(`{"delay":20}`)
				}
				ObserveFronts(idx, FrontChecks{ShortRequests: true}, ev, b, 100, get, nil)
				want := "retry,refresh"
				switch mode {
				case "pinned", "unknown", "member-differs", "early":
					want = "refresh"
				case "bypass-fixed", "direct-still-selected":
					want = "retry"
				}
				if strings.Join(probes, ",") != want {
					t.Fatalf("wanted %s, got %v", want, probes)
				}
				attempts := prior
				if strings.HasPrefix(want, "retry") {
					attempts++
				}
				if b["front:a"].Tried != attempts {
					t.Fatal("incorrect charge", b)
				}
			}
		})
	}
}

func TestFrontSerialRejectMidpoint(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"A": {"REJECT", "fa"}, "B": {"fb", "DIRECT"}},
		Paths:      map[string]map[string]string{"A": {"A": "front:a", "fa": "node:fa", "REJECT": "REJECT"}, "B": {"B": "front:b", "fb": "node:fb", "DIRECT": "DIRECT"}},
		Nodes:      map[string]string{"fa": "fa", "fb": "fb"},
		FrontPools: map[string][]string{"A": {"pa"}, "B": {"pb"}},
	}
	for _, mode := range []string{"ready", "lost", "read-error", "pinned", "late", "weak", "no-room", "parallel", "shared", "single"} {
		t.Run(mode, func(t *testing.T) {
			in := idx
			if mode == "shared" {
				in.FrontPools = map[string][]string{"A": {"pa", "pc"}}
			}
			if mode == "single" {
				in.FastFronts = map[string][]string{"A": {"REJECT", "fa"}}
			}
			in.Weak = mode == "weak"
			events := map[string]MediaEvent{"front:a": {To: "REJECT", At: 82}}
			budgets := map[string]MediaBudget{"front:a": {Tried: 2, Due: 100}}
			var calls []int64
			var tick int64
			get := func(p string) []byte {
				switch p {
				case "/proxies/A":
					if tick == 115 && mode == "read-error" {
						return nil
					}
					if tick == 115 && mode == "pinned" {
						return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"REJECT","fixed":"REJECT"}`)
					}
					return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"REJECT"}`)
				case "/proxies/B":
					return nil
				case compiler.RecoveryDelayPath("fa"):
					calls = append(calls, tick)
				default:
					t.Fatal(p)
				}
				return nil
			}
			for _, at := range []int64{99, 100, 101, 109, 114, 115, 116, 123, 124, 129, 130, 131} {
				tick = at
				if mode == "late" && at >= 115 && at < 124 {
					continue
				}
				ObserveFronts(in, FrontChecks{ShortRequests: mode != "no-room" && (mode != "lost" || at != 109), Parallel: mode == "parallel"}, events, budgets, tick, get, nil)
				if at == 115 && mode == "ready" && (budgets["front:a"].Tried != 3 || budgets["front:a"].Due != 130) {
					t.Fatal(budgets)
				}
			}
			want := []int64{100, 130}
			switch mode {
			case "ready":
				want = []int64{100, 115, 130}
			case "weak":
				want = []int64{100}
			case "single":
				want = []int64{100, 124}
			}
			if !slices.Equal(calls, want) || events["front:a"].To != "REJECT" {
				t.Fatalf("unexpected checks %v, wanted %v", calls, want)
			}
		})
	}
}

func TestFrontCompanionCheck(t *testing.T) {
	for _, mode := range []string{"same", "other-first", "separate", "short", "recent", "later", "last", "too-late", "already-due", "new-fault", "not-returned", "other-policy", "weak", "parallel", "low", "lost", "source-pinned", "bypass-pinned", "pin-later", "no-status", "changed", "multi-member", "shared", "changed-after-arm"} {
		t.Run(mode, func(t *testing.T) {
			idx := compiler.ReviewIndex{
				FastFronts: map[string][]string{"A": {"REJECT", "fa"}, "B": {"fb", "DIRECT"}},
				Paths:      map[string]map[string]string{"A": {"A": "front:a", "fa": "node:fa", "REJECT": "REJECT"}, "B": {"B": "front:b", "fb": "node:fb", "DIRECT": "DIRECT"}},
				Nodes:      map[string]string{"fa": "fa", "fb": "fb"},
				FrontPools: map[string][]string{"A": {"pa"}, "B": {"pb"}},
				Weak:       mode == "weak",
			}
			tries := 3
			due, changed := int64(122), int64(75)
			switch mode {
			case "other-first":
				changed = 51
			case "separate":
				changed = 76
			case "short":
				tries = 2
			case "recent":
				due = 129
			case "later":
				tries, due = 4, 141
			case "last":
				tries, due = 5, 178
			case "too-late":
				tries, due = 6, 191
			case "already-due":
				due = 110
			case "multi-member":
				idx.FastFronts["B"] = []string{"fb", "another", "DIRECT"}
			case "shared":
				idx.FrontPools["B"] = []string{"pb", "pc"}
			}
			ea := MediaEvent{To: "REJECT", At: 60}
			if mode == "other-policy" {
				ea.To = "node:fa"
			}
			ev := map[string]MediaEvent{"front:a": ea, "front:b": {To: "DIRECT", At: changed}}
			b := map[string]MediaBudget{"front:a": {Tried: 3, Due: 154}, "front:b": {Tried: tries, Due: due}}
			if mode == "new-fault" {
				b["front:a"] = MediaBudget{Tried: 1, Due: 110}
			}
			var calls []int64
			var tick int64
			get := func(path string) []byte {
				switch path {
				case "/proxies/A":
					if mode == "source-pinned" {
						return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"fa","alive":true,"fixed":"fa"}`)
					}
					if mode == "not-returned" {
						return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"REJECT"}`)
					}
					return []byte(`{"type":"Fallback","all":["REJECT","fa"],"now":"fa","alive":true}`)
				case "/proxies/B":
					if mode == "changed" || mode == "changed-after-arm" && tick == 102 {
						return []byte(`{"type":"Fallback","all":["fc","DIRECT"],"now":"DIRECT","alive":true}`)
					}
					if mode == "no-status" {
						return nil
					}
					if mode == "bypass-pinned" || mode == "pin-later" && tick == 102 {
						return []byte(`{"type":"Fallback","all":["fb","DIRECT"],"now":"DIRECT","alive":true,"fixed":"DIRECT"}`)
					}
					if mode == "multi-member" {
						return []byte(`{"type":"Fallback","all":["fb","another","DIRECT"],"now":"DIRECT","alive":true}`)
					}
					return []byte(`{"type":"Fallback","all":["fb","DIRECT"],"now":"DIRECT","alive":true}`)
				case compiler.RecoveryDelayPath("fb"):
					calls = append(calls, tick)
					return []byte(`{"delay":7}`)
				case compiler.RecoveryDelayPath("pa"):
					return []byte(`{"delay":12}`)
				case "/proxies/pa":
					return nil
				default:
					t.Fatal(path)
				}
				return nil
			}
			for tick = 100; tick < 110; tick++ {
				ObserveFronts(idx, FrontChecks{ShortRequests: mode != "low" && (mode != "lost" || tick != 102), Parallel: mode == "parallel"}, ev, b, tick, get, nil)
			}
			var want []int64
			switch mode {
			case "same", "other-first", "later", "last":
				want = []int64{103}
			case "recent":
				want = []int64{106}
			}
			if !slices.Equal(calls, want) || b["front:b"].Due != due || b["front:b"].Tried != tries || ev["front:b"].To != "DIRECT" {
				t.Fatalf("companion requests %v, wanted %v, budget %v", calls, want, b)
			}
		})
	}
}
