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

// Generate synthetic controller IDs only in test fixtures.
func testConnectionID(n int) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", n, 0, 0x4000, 0x8000, n)
}

func TestReviewPrivacy(t *testing.T) {
	d := compiler.ReviewIndex{}
	raw := []byte(`{"connections":[{"metadata":{"host":"secret.example.org"},"chains":["private-node","DIRECT"],"download":2,"rule":"Domain","rulePayload":"secret.example.org"}]}`)
	x := ReviewLive(d, "secret.example.org", raw)
	b, _ := json.Marshal(x)
	if x["hits"] != 1 || strings.Contains(string(b), "secret.") || strings.Contains(string(b), "private-node") {
		t.Fatal("raw details in live view")
	}
	if ReviewLive(d, "other.example.org", raw)["hits"] != 0 {
		t.Fatal("other connection")
	}
	if ReviewHealth(d, []byte("{}")) != nil {
		t.Fatal("empty controller")
	}
}

func TestReviewLiveRedactedAgreement(t *testing.T) {
	idx := compiler.ReviewIndex{
		Targets: map[string]string{"outer": "AI", "daily": "PROXY"},
		Pools:   map[string]string{"private-pool": "main"},
		Nodes:   map[string]string{"private-node": "n", "variant": "n"},
	}
	const row = `{"metadata":{"host":"example.invalid."},"chains":["private-node","private-pool","daily","outer"],"rule":"RuleSet","rulePayload":"google_domain","download":1}`
	review := func(rows ...string) map[string]any {
		return ReviewLive(idx, "example.invalid", []byte(`{"connections":[`+strings.Join(rows, ",")+`]}`))
	}
	same := review(row, strings.Replace(row, "private-node", "variant", 1))
	m := same["match"].(map[string]string)
	if same["hits"] != 2 || same["mixed"] != nil || len(m) != 6 || m["exit"] != "policy" ||
		m["target"] != "AI" || m["pool"] != "main" || m["node"] != "n" || m["rule"] != "RuleSet" || m["service"] != "google" {
		t.Fatal(same)
	}
	for _, alt := range []string{strings.Replace(row, "outer", "other", 1), strings.Replace(row, "google_domain", "github_domain", 1)} {
		if result := review(row, alt, row); result["hits"] != 3 || result["mixed"] != true || result["match"] != nil {
			t.Fatal(result)
		}
	}
}

func TestControllerReviewBoundaries(t *testing.T) {
	if ReviewRules([]byte("bad")) != nil || ReviewRules(make([]byte, 1<<20+1)) != nil {
		t.Fatal("unsafe controller response")
	}
	idx := compiler.ReviewIndex{Nodes: map[string]string{"private": "n"}, Pools: map[string]string{"pool": "p"}, Members: map[string][]string{"p": {"n"}}}
	x := ReviewHealth(idx, []byte(`{"proxies":{"private":{"alive":true},"pool":{"now":"private","all":["private"]}}}`))
	b, _ := json.Marshal(x)
	if strings.Contains(string(b), "private") || x["selected"].(map[string]string)["p"] != "n" {
		t.Fatal("bad health mapping")
	}
}

func TestDNSObservedAndReconnect(t *testing.T) {
	idx := compiler.ReviewIndex{Pools: map[string]string{"landing": "pool"}, Targets: map[string]string{"backup": "AI", "guard": "HQ_IP", "Proxies": "PROXY"}}
	id := testConnectionID(1)
	item := `{"id":"` + id + `","metadata":{"network":"tcp","type":"Inner","destinationIP":"1.1.1.1","destinationPort":"443"},"chains":["sensitive-name","Proxies","backup"],"upload":110,"download":50}`
	before, after := "{}", item
	group := `{"alive":true,"now":"landing"}`
	calls := 0
	get := func(path string) []byte {
		if path == "/connections" {
			calls++
			raw := after
			if calls == 1 {
				raw = before
			}
			return []byte(`{"connections":[` + raw + `]}`)
		}
		if path == "/proxies/backup" {
			return []byte(group)
		}
		if path == "/dns/query?name=example.org&type=A" {
			return []byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"}]}`)
		}
		return nil
	}
	probe := func() map[string]any { calls = 0; return ProbeDNS(idx, "example.org", get) }
	res := probe()
	if res["reused"] != false || res["stale_group"] != "AI" || res["result"] != "resolved" || !res["path"].(dnsPath).Fallback {
		t.Fatal(res)
	}
	b, _ := json.Marshal(res)
	for _, bad := range []string{id, "sensitive-name", "1.1.1.1", "192.0.2.1", "example.org"} {
		if strings.Contains(string(b), bad) {
			t.Fatal("leak")
		}
	}
	cfg := map[string]any{"pools": []any{"pool"}, "fail_closed": false}
	if count, ok := ReconnectDNS(idx, "AI", cfg, get, func(s string) bool { return s == id }); !ok || count != 1 {
		t.Fatal("valid reconnect")
	}
	before = strings.ReplaceAll(strings.ReplaceAll(item, "110,", "100,"), "50}", "20}")
	if r := probe(); r["reused"] != true {
		t.Fatal("existing connection missing", r)
	}
	before = item
	if probe()["path"] != nil {
		t.Fatal("stale counter")
	}
	before = "{}"
	after = item + "," + strings.NewReplacer(id, "second", "Proxies", "landing").Replace(item)
	if r := probe(); r["mixed"] != true || r["path"] != nil || r["stale_group"] != nil {
		t.Fatal("ambiguous route", r)
	}
	deny := func(string) bool { t.Fatal("closed unrelated connection"); return false }
	for _, v := range []string{strings.Replace(item, "Inner", "HTTP", 1), strings.Replace(item, "1.1.1.1", "192.0.2.1", 1), strings.Replace(item, id, "../bad", 1), strings.Replace(item, "backup", "guard", 1), strings.Replace(item, "Proxies", "landing", 1), strings.Replace(item, `"Proxies"`, `"Proxies","landing"`, 1)} {
		after = v
		if _, ok := ReconnectDNS(idx, "AI", cfg, get, deny); ok {
			t.Fatal("unsafe reconnect")
		}
	}
	after = item
	group = `{"alive":true,"now":"Proxies"}`
	if _, ok := ReconnectDNS(idx, "AI", cfg, get, deny); ok {
		t.Fatal("still in fallback")
	}
}

func TestReviewSharedPoolHealth(t *testing.T) {
	idx := compiler.ReviewIndex{Nodes: map[string]string{"std": "n", "n~low_cost": "n"}, Fronts: map[string]string{"n~low_cost": "cheap"}, Pools: map[string]string{"landing": "p"}, Members: map[string][]string{"p": {"n"}}, Variants: map[string]map[string]string{"p": {"n": "n~low_cost"}}}
	raw := []byte(`{"proxies":{"std":{"alive":true},"n~low_cost":{"alive":false},"cheap":{"alive":false},"landing":{"now":"n~low_cost","all":["n~low_cost"]}}}`)
	x := ReviewHealth(idx, raw)
	b, _ := json.Marshal(x)
	if !*x["nodes"].(map[string]health)["n"].Alive || *x["per_pool"].(map[string]map[string]health)["p"]["n"].Alive || strings.Contains(string(b), "~") {
		t.Fatal("wrong branch health or alias exposed")
	}
}

func TestReviewPoolSelectionNeedsAppliedMembers(t *testing.T) {
	idx := compiler.ReviewIndex{
		Nodes:    map[string]string{"base": "n", "n~cost": "n", "other": "o"},
		Pools:    map[string]string{"P": "p", "S": "s"},
		Members:  map[string][]string{"p": {"n", "o"}, "s": {"n"}},
		Variants: map[string]map[string]string{"s": {"n": "n~cost"}},
		Targets:  map[string]string{"Y": "YOUTUBE"},
	}
	for _, tc := range []struct{ all, now, choice string }{
		{`["base","other"]`, "base", "n"},
		{`["base","other"]`, "n~cost", ""},
		{`["other","base"]`, "base", ""},
		{`["n~cost","other"]`, "n~cost", ""},
		{`["base"]`, "base", ""},
		{`null`, "base", ""},
	} {
		doc := fmt.Sprintf(`{"proxies":{"Y":{"now":"P"},"P":{"all":%s,"now":%q,"alive":true},"S":{"all":["n~cost"],"now":"n~cost"},"base":{"alive":false},"n~cost":{"alive":true}}}`, tc.all, tc.now)
		h := ReviewHealth(idx, []byte(doc))
		choices := h["selected"].(map[string]string)
		if choices["p"] != tc.choice || choices["s"] != "n" || (len(h["media"].(map[string][]string)["YOUTUBE"]) != 0) != (tc.choice != "") {
			t.Fatal(tc, h)
		}
		if tc.all != `["base","other"]` {
			changed, present := h["pool_pending"].(map[string]bool)["p"]
			if !present || changed != (tc.all != "null") || h["groups"].(map[string]string)["p"] != "" || h["pool_health"].(map[string]bool)["p"] {
				t.Fatal(tc, h)
			}
		}
	}
}

func TestMediaPathPrivacy(t *testing.T) {
	idx := compiler.ReviewIndex{Targets: map[string]string{"YouTube": "YOUTUBE"}, Subscriptions: map[string]string{"jp": "sub:a:JP"}}
	x := ReviewHealth(idx, []byte(`{"proxies":{"YouTube":{"now":"jp"},"jp":{"now":"private.example","all":["other","private.example"]}}}`))
	b, _ := json.Marshal(x)
	if strings.Contains(string(b), "private") || !strings.Contains(string(b), `"YOUTUBE":["sub:a:JP","#2"]`) {
		t.Fatal("wrong or unredacted path")
	}
	x = ReviewHealth(idx, []byte(`{"proxies":{"YouTube":{"now":"jp"},"jp":{"type":"Smart","now":"private.example","all":["another"]}}}`))
	b, _ = json.Marshal(x)
	if strings.Contains(string(b), "private") || !strings.Contains(string(b), `"YOUTUBE":["sub:a:JP","SMART"]`) {
		t.Fatal("smart selection not reported safely")
	}
}

func TestMediaDNSReconnect(t *testing.T) {
	idx := compiler.ReviewIndex{Subscriptions: map[string]string{"jp": "sub:a:JP"}, Pools: map[string]string{"pool": "p"}, Targets: map[string]string{"YouTube": "YOUTUBE", "Netflix": "NETFLIX", "Proxies": "PROXY"}}
	id := testConnectionID(1)
	row := `{"id":"` + id + `","metadata":{"network":"tcp","type":"Inner","destinationIP":"1.1.1.1","destinationPort":"443"},"chains":["provider-name","jp","YouTube"],"upload":110,"download":50}`
	group := `{"type":"Fallback","alive":true,"now":"pool"}`
	rows := row
	calls := 0
	get := func(path string) []byte {
		switch path {
		case "/proxies/YouTube":
			return []byte(group)
		case "/connections":
			calls++
			if calls == 1 {
				return []byte(`{"connections":[]}`)
			}
			return []byte(`{"connections":[` + rows + `]}`)
		}
		return []byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"}]}`)
	}
	x := ProbeDNS(idx, "example.org", get)
	if x["stale_group"] != "YOUTUBE" {
		t.Fatal(x)
	}
	cfg := map[string]any{"members": []any{"pool:p", "sub:a:JP"}}
	for _, now := range []string{"pool", "Proxies", "REJECT", "jp", "unknown"} {
		cfg["fail_closed"] = now == "REJECT"
		group = `{"type":"Fallback","alive":true,"now":"` + now + `"}`
		n, ok := ReconnectDNS(idx, "YOUTUBE", cfg, get, func(s string) bool { return s == id })
		if ok != (now != "jp" && now != "unknown") || ok != (n == 1) {
			t.Fatal(now, n, ok)
		}
	}
	group = `{"type":"Fallback","alive":false,"now":"REJECT"}`
	deny := func(string) bool { t.Fatal("unrelated connection closed"); return false }
	for _, rows = range []string{strings.Replace(row, "YouTube", "Netflix", 1), strings.Replace(row, "jp", "private", 1), strings.Replace(row, "Inner", "HTTP", 1)} {
		ReconnectDNS(idx, "YOUTUBE", cfg, get, deny)
	}
	rows = row
	group = `{"type":"Selector","alive":true,"now":"pool"}`
	ReconnectDNS(idx, "YOUTUBE", cfg, get, deny)
}

func TestAutomaticMediaDNS(t *testing.T) {
	idx := compiler.ReviewIndex{Subscriptions: map[string]string{"jp": "sub:a:JP"}, Pools: map[string]string{"pool": "p"}, Targets: map[string]string{"YouTube": "YOUTUBE", "Netflix": "NETFLIX", "Proxies": "PROXY"}}
	id := testConnectionID(1)
	row := `{"id":"` + id + `","metadata":{"network":"tcp","type":"Inner","destinationIP":"1.1.1.1","destinationPort":"443"},"chains":["private","jp","YouTube"],"upload":50,"download":100}`
	netflix := strings.NewReplacer("YouTube", "Netflix", id, testConnectionID(2)).Replace(row)
	browser := strings.NewReplacer("Inner", "HTTP", id, testConnectionID(3)).Replace(row)
	rows := `{"connections":[` + strings.Join([]string{row, netflix, browser}, ",") + "]}"
	exits := map[string]any{"youtube": map[string]any{"members": []any{"sub:a:JP", "pool:p"}, "fail_closed": true}}
	events := map[string]MediaEvent{}
	now := "jp"
	order := `"REJECT","jp","pool"`
	calls, closes := 0, 0
	get := func(p string) []byte {
		if p == "/connections" {
			calls++
			return []byte(rows)
		}
		if p != "/proxies/YouTube" {
			t.Fatal("unexpected path", p)
		}
		return []byte(`{"type":"Fallback","now":"` + now + `","alive":true,"all":[` + order + `]}`)
	}
	observed := int64(42)
	tick := func() bool {
		return ObserveMedia(idx, nil, false, exits, events, nil, observed, get, func(s string) bool {
			if s != id {
				t.Fatal("unrelated connection")
			}
			closes++
			return closes > 1
		})
	}
	if !tick() || tick() || calls != 1 || closes != 0 || events["YOUTUBE"].At != 0 {
		t.Fatal("initial or unchanged selection")
	}
	now = "pool"
	if !tick() || !events["YOUTUBE"].Retry || closes != 1 {
		t.Fatal("missing retry")
	}
	if !tick() || tick() || closes != 2 || events["YOUTUBE"] != (MediaEvent{To: "pool:p", From: "sub:a:JP", At: 42}) {
		t.Fatal("failed retry", events)
	}
	now = "REJECT"
	order = `"REJECT","pool","jp"`
	if tick() || closes != 2 {
		t.Fatal("drifted group allowed")
	}
	observed = 65
	order = `"REJECT","jp","pool"`
	if !tick() || closes != 3 || events["YOUTUBE"].To != "REJECT" || events["YOUTUBE"].Previous != 42 {
		t.Fatal("strict guard")
	}
	now = "jp"
	if !tick() || closes != 3 || events["YOUTUBE"].From != "REJECT" {
		t.Fatal("recovery")
	}
}

func TestDNSBatches(t *testing.T) {
	idx := compiler.ReviewIndex{Subscriptions: map[string]string{"jp": "sub:a:JP"}, Pools: map[string]string{"pool": "p"}, Targets: map[string]string{"YouTube": "YOUTUBE"}}
	ids := []string{}
	for n := 1; n <= 9; n++ {
		ids = append(ids, testConnectionID(n))
	}
	now := "pool"
	get := func(p string) []byte {
		if p != "/connections" {
			return []byte(`{"type":"Fallback","now":"` + now + `","alive":true}`)
		}
		rows := []string{}
		for _, id := range ids {
			rows = append(rows, `{"id":"`+id+`","metadata":{"network":"tcp","type":"Inner","destinationIP":"1.1.1.1","destinationPort":"443"},"chains":["x","jp","YouTube"],"upload":1,"download":1}`)
		}
		return []byte(`{"connections":[` + strings.Join(rows, ",") + "]}")
	}
	closeOne := func(id string) bool {
		if ids[0] != id {
			t.Fatal("unexpected id")
		}
		ids = ids[1:]
		return true
	}
	for i, want := range []int{4, 4, 1} {
		if n, ok := reconnect(idx, "YOUTUBE", "pool", get, closeOne, nil, nil); n != want || ok != (i == 2) {
			t.Fatal(n, ok)
		}
		now = "jp"
		if n, ok := reconnect(idx, "YOUTUBE", "pool", get, closeOne, nil, nil); n != 0 || ok {
			t.Fatal("stale choice")
		}
		now = "pool"
	}
}

func TestMediaWaiting(t *testing.T) {
	idx := compiler.ReviewIndex{Targets: map[string]string{"m": "STREAM"}}
	for _, tc := range []struct{ now, his, want string }{{"REJECT", "[]", "waiting"}, {"REJECT", "[{\"delay\":0}]", "reject"}, {"hk", "[]", ""}} {
		raw := []byte(`{"proxies":{"m":{"type":"Fallback","all":["REJECT","hk"],"now":"` + tc.now + `"},"hk":{"history":` + tc.his + `}}}`)
		h := ReviewHealth(idx, raw)
		if h["blocked"].(map[string]string)["STREAM"] != tc.want {
			t.Fatal(h)
		}
	}
}

func TestMediaRecoveryBounded(t *testing.T) {
	idx := compiler.ReviewIndex{Subscriptions: map[string]string{"hk": "sub:b:HK"}, Targets: map[string]string{"海外流媒体": "STREAM", "Proxies": "PROXY"}}
	cfg := map[string]any{"members": []any{"sub:b:HK"}, "fail_closed": true, "service_probe": true}
	exits := map[string]any{"stream": cfg}
	ev := map[string]MediaEvent{}
	b := map[string]MediaBudget{}
	order, now := `"REJECT","hk"`, "REJECT"
	var site, generic int
	get := func(p string) []byte {
		if p == "/connections" {
			return []byte(`{"connections":[]}`)
		}
		if p == "/proxies/hk" {
			return []byte("{" + probeSnapshot(time.Now(), 220, gateURL) + "}")
		}
		if strings.Contains(p, "/delay?") {
			if !strings.HasPrefix(p, "/proxies/hk/delay?") {
				t.Fatal("unexpected exit")
			}
			if strings.Contains(p, "open.spotify.com") {
				if !strings.Contains(p, "expected=200-399") {
					t.Fatal("wrong status range")
				}
				site++
				return nil
			}
			if !strings.Contains(p, "www.gstatic.com") {
				t.Fatal("unknown endpoint")
			}
			generic++
			return []byte(`{"delay":220}`)
		}
		return []byte(`{"type":"Fallback","alive":true,"now":"` + now + `","all":[` + order + `]}`)
	}
	tick := func(at int64) {
		ObserveMedia(idx, nil, false, exits, ev, b, at, get, func(string) bool { t.Fatal("unexpected close"); return false })
	}
	tick(10)
	tick(15)
	if site != 0 || generic != 0 {
		t.Fatal("early probe")
	}
	order = `"REJECT","changed"`
	tick(20)
	if site != 0 {
		t.Fatal("unverified member probed")
	}
	order = `"REJECT","hk"`
	for _, at := range []int64{21, 22, 31, 41, 51, 61, 71, 91, 120, 200, 400} {
		tick(at)
	}
	if site != 4 || generic != 4 || ev["STREAM"].Recheck != "site" || ev["STREAM"].To != "REJECT" {
		t.Fatal(site, generic, ev)
	}
	now = "hk"
	tick(410)
	tick(420)
	if len(b) != 0 || ev["STREAM"].Recheck != "" || site != 4 || generic != 4 {
		t.Fatal("unexpected steady probe")
	}
	delete(cfg, "service_probe")
	cfg["fail_closed"] = false
	now = "Proxies"
	order = `"hk","Proxies"`
	tick(430)
	tick(440)
	if site != 4 || generic != 5 || ev["STREAM"].To != "PROXY" {
		t.Fatal("default must not contact service or force selection")
	}
}

func TestMediaRecheckAfterFailure(t *testing.T) {
	c := mediaCandidate{group: "海外流媒体", member: "region", site: true, budget: MediaBudget{Tried: 1}}
	for _, tc := range []struct {
		site, base bool
		want       string
	}{{true, true, "checked"}, {false, true, "site"}, {false, false, "unconfirmed"}, {true, false, "checked"}} {
		var order string
		got := checkMember(c, func(path string) []byte {
			if path == "/proxies/region" {
				url, _ := compiler.MediaProbeTarget(c.group, strings.HasSuffix(order, "s"))
				return []byte("{" + probeSnapshot(time.Now(), 250, url) + "}")
			}
			ok := tc.base
			if strings.Contains(path, "open.spotify.com") {
				order += "s"
				ok = tc.site
			} else {
				order += "g"
			}
			if ok {
				return []byte(`{"delay":250}`)
			}
			return nil
		})
		if got != tc.want || order != "gs" {
			t.Fatal(got, order)
		}
	}
}
func TestMediaRecheckSkipsStaleSelection(t *testing.T) {
	idx := compiler.ReviewIndex{Subscriptions: map[string]string{"sub": "sub:a"}, Targets: map[string]string{"YouTube": "YOUTUBE"}}
	exits := map[string]any{"youtube": map[string]any{"members": []any{"sub:a"}, "fail_closed": true, "service_probe": true}}
	b := map[string]MediaBudget{"YOUTUBE": {Due: 10}}
	e := map[string]MediaEvent{"YOUTUBE": {To: "REJECT"}}
	calls := 0
	get := func(path string) []byte {
		calls++
		if path != "/proxies/YouTube" {
			t.Fatal("stale probe", path)
		}
		if calls == 1 {
			return []byte(`{"type":"Fallback","now":"REJECT","all":["REJECT","sub"]}`)
		}
		return []byte(`{"type":"Fallback","now":"sub","all":["REJECT","sub"]}`)
	}
	if ObserveMedia(idx, nil, true, exits, e, b, 20, get, nil) || calls != 1 || b["YOUTUBE"] != (MediaBudget{Due: 10}) {
		t.Fatal("handoff must sample the group without probing or using a retry")
	}
	calls = 0
	if ObserveMedia(idx, nil, false, exits, e, b, 20, get, nil) || calls != 2 || b["YOUTUBE"].Tried != 0 {
		t.Fatal("charged stale sample")
	}
}

func TestPathSelectionPrivacy(t *testing.T) {
	idx := compiler.ReviewIndex{Paths: map[string]map[string]string{"hub": {"hub": "front:mygroup", "allowed": "node:a"}}}
	for _, name := range []string{"allowed", "private.example.invalid", ""} {
		data := map[string]proxyStats{"hub": {Now: name, All: []string{name}}}
		sel := pathSelections(idx, data, map[string]string{})
		if name == "allowed" {
			if sel["front:mygroup"] != "node:a" {
				t.Fatal("lost allowed selection")
			}
		} else if len(sel) != 0 {
			t.Fatal("unknown selection")
		}
	}
}

func TestFastSharedChecks(t *testing.T) {
	idx := compiler.ReviewIndex{Members: map[string][]string{"main": {"x"}}, Nodes: map[string]string{"X": "x"}, Pools: map[string]string{"P": "main"}, Targets: map[string]string{"a": "AI", "h": "HQ_IP", "y": "YOUTUBE", "Proxies": "PROXY"}}
	a := map[string]any{"pools": []any{"main"}, "fast_recovery": true, "fail_closed": true}
	h := map[string]any{"pools": []any{"main"}, "fast_recovery": true, "fail_closed": false, "fallback": "PROXY"}
	exits := map[string]any{"ai": a, "hq_ip": h, "youtube": map[string]any{"members": []any{"pool:main"}, "fail_closed": true}}
	ev := map[string]MediaEvent{}
	budgets := map[string]MediaBudget{}
	hits := 0
	get := func(path string) []byte {
		switch path {
		case "/proxies/P":
			return []byte(`{"type":"Fallback","now":"X","all":["X"],"alive":false}`)
		case "/proxies/a", "/proxies/y":
			return []byte(`{"type":"Fallback","all":["REJECT","P"],"now":"REJECT"}`)
		case "/proxies/h":
			return []byte(`{"type":"Fallback","alive":true,"all":["P","Proxies"],"now":"Proxies"}`)
		case "/connections":
			return []byte(`{"connections":[]}`)
		}
		if strings.HasPrefix(path, "/proxies/P/delay?") && strings.Contains(path, "www.gstatic.com") {
			hits++
			return []byte(`{"delay":23}`)
		}
		t.Fatal(path)
		return nil
	}
	tick := func(at int64) {
		ObserveMedia(idx, nil, false, exits, ev, budgets, at, get, func(string) bool { t.Fatal("unexpected DNS close"); return false })
	}
	tick(1)
	tick(4)
	if hits != 0 || ev["AI"].To != "REJECT" || ev["HQ_IP"].To != "PROXY" {
		t.Fatal("early or forced selection")
	}
	tick(7)
	tick(10)
	if hits != 1 || len(budgets) != 3 {
		t.Fatal(hits, budgets)
	}
	for _, b := range budgets {
		if b.Tried != 1 {
			t.Fatal("duplicate recheck", b)
		}
	}
	idx.Weak = true
	clear(ev)
	clear(budgets)
	tick(20)
	if len(budgets) != 3 || budgets["YOUTUBE"].Due == 0 || hits != 1 {
		t.Fatal("weak network", budgets)
	}
	tick(26)
	if hits != 2 || budgets["HQ_IP"].Tried != 1 || budgets["AI"].Tried != 1 {
		t.Fatal("shared weak check", hits, budgets)
	}
	clear(ev)
	clear(budgets)
	idx.Weak = false
	delete(a, "fast_recovery")
	h["pools"] = []any{"wrong"}
	tick(21)
	if len(budgets) != 1 {
		t.Fatal("inactive or mismatched group", budgets)
	}
}

func TestSmartPoolAndStalePin(t *testing.T) {
	idx := compiler.ReviewIndex{Targets: map[string]string{"Netflix": "NETFLIX", "Proxies": "PROXY", "cost": "LOW_COST"}, Pools: map[string]string{"land": "cheap"}, Members: map[string][]string{"cheap": {"n"}}, Nodes: map[string]string{"hidden": "n"}, Fronts: map[string]string{"hidden": "f"}}
	parent := `{"type":"Fallback","now":"land","all":["land","Proxies"],"alive":true,"fixed":"cost"}`
	smart := `{"type":"Smart","alive":true,"now":"Smart dynamic","all":["hidden"]}`
	raw := []byte(`{"proxies":{"Netflix":` + parent + `,"land":` + smart + `}}`)
	h := ReviewHealth(idx, raw)
	enc, _ := json.Marshal(h)
	if strings.Contains(string(enc), "hidden") || strings.Contains(string(enc), "dynamic") || !strings.Contains(string(enc), `["pool:cheap","SMART"]`) || h["pins"].(map[string]string)["NETFLIX"] != "stale" {
		t.Fatal(string(enc))
	}
	for _, v := range []struct {
		doc string
		ok  bool
	}{
		{smart, true}, {strings.Replace(smart, "hidden", "other", 1), false},
		{strings.Replace(smart, "Smart dynamic", "REJECT", 1), false}, {strings.Replace(smart, "Smart dynamic", "unknown", 1), false},
		{strings.Replace(smart, `{"type"`, `{"fixed":"hidden","type"`, 1), false},
		{strings.Replace(smart, `["hidden"]`, `["hidden","other"]`, 1), false},
	} {
		var p proxyStats
		ok, _ := landingSelection(&idx, "f", "land", &p, func(string) []byte { return []byte(v.doc) })
		if ok != v.ok || ok && p.Now != "hidden" {
			t.Fatal("unsafe Smart member decision", p)
		}
	}
	cfg := map[string]any{"members": []any{"pool:cheap"}, "fail_closed": false}
	for _, mode := range []string{"valid", "stale", "race", "order", "incomplete", "not_cleared"} {
		reads, deleted := 0, 0
		get := func(s string) []byte {
			if s != "/proxies/Netflix" {
				t.Fatal(s)
			}
			reads++
			v := parent
			switch {
			case mode == "valid" || mode == "race" && reads == 2:
				v = strings.Replace(v, "cost", "Proxies", 1)
			case mode == "order":
				v = strings.Replace(v, `["land","Proxies"]`, `["Proxies","land"]`, 1)
			case mode == "incomplete":
				return nil
			case deleted == 1 && mode != "not_cleared":
				v = strings.Replace(v, "cost", "", 1)
			}
			return []byte(v)
		}
		ok := ReleaseMediaPin(idx, "NETFLIX", cfg, get, func(n string) bool {
			if n != "Netflix" {
				t.Fatal(n)
			}
			deleted++
			return true
		})
		if ok != (mode == "stale") || (deleted == 1) != (mode == "stale" || mode == "not_cleared") {
			t.Fatal(mode, ok, deleted)
		}
	}
}

func TestMediaShareDNSRead(t *testing.T) {
	idx := compiler.ReviewIndex{Targets: map[string]string{"Netflix": "NETFLIX", "YouTube": "YOUTUBE", "Proxies": "PROXY"}, Pools: map[string]string{"pool": "p"}}
	cfg := map[string]any{"members": []any{"pool:p"}}
	counts := map[string]int{}
	get := func(s string) []byte {
		counts[s]++
		if s == "/connections" {
			return []byte(`{"connections":[]}`)
		}
		return []byte(`{"type":"Fallback","now":"pool","all":["pool","Proxies"],"alive":true}`)
	}
	events := map[string]MediaEvent{}
	ObserveMedia(idx, nil, false, map[string]any{"youtube": cfg, "netflix": cfg}, events, nil, 10, get, func(string) bool { t.Fatal("no DNS flow"); return false })
	if len(events) != 2 || counts["/connections"] != 1 || counts["/proxies/YouTube"] != 3 || counts["/proxies/Netflix"] != 3 {
		t.Fatal(counts)
	}
}

func TestSmartConfirmedFailureSurvivesPoolHealth(t *testing.T) {
	idx := compiler.ReviewIndex{FastFronts: map[string][]string{"F": {"REJECT", "A"}}, FrontPools: map[string][]string{"F": {"P"}}, Pools: map[string]string{"P": "p"}, Members: map[string][]string{"p": {"n"}}, Nodes: map[string]string{"N": "n"}, Fronts: map[string]string{"N": "F"}}
	get := func(s string) []byte {
		switch s {
		case "/proxies/P":
			return []byte(`{"type":"Smart","now":"Smart routing","all":["N"],"alive":true}`)
		case "/proxies/N":
			return []byte(`{"alive":false,"history":[{"delay":0}]}`)
		}
		t.Fatal(s)
		return nil
	}
	for _, tc := range []struct {
		b    MediaBudget
		want string
	}{{MediaBudget{}, ""}, {MediaBudget{Tried: 1, Suspect: "other"}, ""}, {MediaBudget{Tried: 1, Suspect: "n"}, "N"}} {
		name, _, _, ok := stalledLanding(&idx, "F", get, &streamSamples{}, &tc.b, 0)
		if !ok || name != tc.want {
			t.Fatal(tc, name)
		}
	}
}

func TestReviewCheckTimes(t *testing.T) {
	idx := compiler.ReviewIndex{Nodes: map[string]string{"N": "n"}, Pools: map[string]string{"P": "p"}, Members: map[string][]string{"p": {"n"}}}
	h := ReviewHealth(idx, []byte(`{"proxies":{"N":{"alive":false,"history":[{"time":"2026-01-01T00:00:00Z","delay":0}]},"P":{"type":"Smart","now":"Smart","all":["N"],"alive":true,"history":[{"time":"2026-01-01T08:04:44.001+08:00","delay":1}]}}}`))
	if n := h["nodes"].(map[string]health)["n"]; n.At == 0 || h["pool_at"].(map[string]int64)["p"]-n.At != 284 || *n.Alive || !h["pool_health"].(map[string]bool)["p"] {
		t.Fatal(h)
	}
	h = ReviewHealth(idx, []byte(`{"proxies":{"N":{"history":[{"time":"private"}]}}}`))
	if h["nodes"].(map[string]health)["n"].At != 0 {
		t.Fatal(h)
	}
}

func TestSmartMixedPoolsAndSubscription(t *testing.T) {
	idx := compiler.ReviewIndex{
		Targets:       map[string]string{"Y": "YOUTUBE", "N": "NETFLIX", "S": "STREAM", "cost": "LOW_COST"},
		Pools:         map[string]string{"M": "main", "C": "cheap"},
		Subscriptions: map[string]string{"U": "sub:other"},
		Nodes:         map[string]string{"A": "a", "B": "b", "D": "d", "E": "e", "F": "f"},
		Members:       map[string][]string{"main": {"a", "b", "d", "e", "f"}, "cheap": {"a"}},
	}
	const doc = `{"proxies":{
		"Y":{"type":"Fallback","now":"M","all":["M","U"]},
		"N":{"type":"Fallback","now":"C","all":["C","U"],"fixed":"cost"},
		"S":{"type":"Fallback","now":"C","all":["C","U"],"fixed":"cost"},
		"M":{"type":"Smart","now":"Smart dynamic","alive":true,"all":["A","B","D","E","F"]},
		"C":{"type":"Smart","now":"Smart dynamic","alive":true,"all":["A"]},
		"U":{"type":"Smart","now":"Smart dynamic","all":["private subscription node"]},
		"A":{"alive":false},"B":{"alive":true},"D":{"alive":true},"E":{"alive":true},"F":{"alive":false}}}`
	for _, tc := range []struct{ from, to, want string }{
		{"", "", "pool:main/SMART"},
		{`"M","all"`, `"U","all"`, "sub:other/SMART"},
		{`"A","B"`, `"B","A"`, ""},
		{`"E","F"`, `"E"`, ""},
		{`"E","F"`, `"E","unknown"`, ""},
	} {
		h := ReviewHealth(idx, []byte(strings.Replace(doc, tc.from, tc.to, 1)))
		media := h["media"].(map[string][]string)
		pins := h["pins"].(map[string]string)
		if strings.Join(media["YOUTUBE"], "/") != tc.want || len(pins) != 2 || h["selected"].(map[string]string)["main"] != "" {
			t.Fatal(tc, h)
		}
		for _, key := range []string{"NETFLIX", "STREAM"} {
			if strings.Join(media[key], "/") != "pool:cheap/SMART" || pins[key] != "stale" {
				t.Fatal(tc, h)
			}
		}
		if b, _ := json.Marshal(h); strings.Contains(string(b), "private subscription node") {
			t.Fatal("provider node name exposed")
		}
	}
}

func TestWeakLateLanding(t *testing.T) {
	idx := compiler.ReviewIndex{
		Weak: true, Targets: map[string]string{"A": "AI", "H": "HQ_IP", "backup": "PROXY"},
		Pools: map[string]string{"P": "p"}, Members: map[string][]string{"p": {"n"}}, Nodes: map[string]string{"N": "n"},
	}
	exits := map[string]any{
		"ai":    map[string]any{"pools": []any{"p"}, "fast_recovery": true},
		"hq_ip": map[string]any{"pools": []any{"p"}, "fast_recovery": true, "fail_closed": false, "fallback": "PROXY"},
	}
	events := map[string]MediaEvent{}
	budgets := map[string]MediaBudget{}
	probes := 0
	node := ""
	pool := `{"type":"Fallback","now":"N","all":["N"],"alive":false,"history":[{"delay":0,"time":"1970-01-01T00:01:00Z"}]}`
	online, fixed := false, false
	get := func(path string) []byte {
		switch path {
		case "/connections":
			return []byte(`{"connections":[]}`)
		case "/proxies/A", "/proxies/H":
			all, sel := `["REJECT","P"]`, "REJECT"
			if path == "/proxies/H" {
				all, sel = `["P","backup"]`, "backup"
			}
			if online {
				sel = "P"
			}
			pin := ""
			if fixed {
				pin = sel
			}
			return []byte(fmt.Sprintf(`{"type":"Fallback","now":%q,"all":%s,"fixed":%q,"alive":true}`, sel, all, pin))
		case "/proxies/P":
			return []byte(pool)
		case "/proxies/N":
			return []byte(node)
		case compiler.RecoveryDelayPath("P"):
			probes++
			return []byte(`{"delay":43}`)
		}
		t.Fatal(path)
		return nil
	}
	tick := func(n int64) {
		ObserveMedia(idx, nil, false, exits, events, budgets, n, get, func(string) bool { t.Fatal("unexpected close"); return false })
	}
	for _, n := range []int64{1, 7, 13, 25, 49, 100, 140} {
		tick(n)
	}
	if probes != 4 || events["AI"].To != "REJECT" || events["HQ_IP"].To != "PROXY" {
		t.Fatal(probes, events)
	}
	for _, bad := range []string{"00:00:58", "00:01:32", "00:03:00", "invalid"} {
		node = fmt.Sprintf(`{"alive":true,"history":[{"delay":1,"time":"1970-01-01T%sZ"}]}`, bad)
		tick(150)
	}
	node = `{"alive":true,"history":[{"delay":23,"time":"1970-01-01T00:02:34Z"}]}`
	fixed = true
	tick(155)
	fixed = false
	for _, bad := range []string{strings.Replace(pool, "N", "X", 1), strings.Replace(pool, "Fallback", "Selector", 1), strings.Replace(pool, "false", "true", 1)} {
		orig := pool
		pool = bad
		tick(156)
		pool = orig
	}
	if probes != 4 {
		t.Fatal("stale, future or mismatched evidence", probes)
	}
	tick(157)
	tick(160)
	if probes != 5 || events["AI"].To != "REJECT" || events["HQ_IP"].To != "PROXY" {
		t.Fatal("late recheck did not preserve actual choices", probes, events)
	}
	online = true
	tick(162)
	tick(800)
	if probes != 5 || len(budgets) != 0 || events["AI"].To != "pool:p" || events["HQ_IP"].To != "pool:p" {
		t.Fatal("did not settle", probes, budgets, events)
	}
}

func TestDNSFamilyIsolation(t *testing.T) {
	for _, tc := range []struct {
		v6         bool
		rr         int
		data, want string
	}{
		{false, 1, "192.0.2.1", "resolved"}, {true, 28, "2001:db8::1", "resolved"},
		{true, 1, "192.0.2.1", "no_answer"}, {false, 28, "2001:db8::1", "no_answer"},
		{true, 28, "::ffff:192.0.2.1", "no_answer"}, {true, 28, "fe80::1%eth0", "no_answer"},
	} {
		got := DNSAnswer("example.org", tc.v6, func(path string) []byte {
			if path != "/dns/query?name=example.org&type="+map[bool]string{true: "AAAA", false: "A"}[tc.v6] {
				t.Fatal(path)
			}
			return []byte(fmt.Sprintf("{\"Status\":0,\"Answer\":[{\"Type\":%d,\"data\":%q}]}", tc.rr, tc.data))
		})
		if got != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func TestRecoveryTraffic(t *testing.T) {
	idx := compiler.ReviewIndex{
		Targets: map[string]string{"HQ": "HQ_IP"},
		Pools:   map[string]string{"previous": "a", "current": "b"},
	}
	events := map[string]MediaEvent{"HQ_IP": {From: "pool:a", To: "pool:b", At: 100}}
	flow := func(id, via, at string, down int) string {
		return fmt.Sprintf(`{"id":%q,"chains":["private",%q,"HQ"],"start":"1970-01-01T00:01:%sZ","metadata":{"type":"HTTP","network":"tcp"},"upload":5,"download":%d}`, id, via, at, down)
	}
	prev, cur := flow("old", "previous", "20", 5), flow("new", "current", "41", 2)
	for _, tc := range []struct{ first, next, want string }{
		{prev, prev, ""}, {prev, flow("old", "previous", "20", 12), "old"},
		{prev + "," + cur, flow("old", "previous", "20", 12), "both"},
		{prev, flow("other", "previous", "20", 12), ""},
		{cur, "", "new"}, {flow("new", "current", "40", 4), "", ""},
		{flow("wrong", "previous", "41", 8), "", ""},
		{flow("empty", "current", "42", 0), "", ""},
		{strings.Replace(cur, "HTTP", "Inner", 1), "", ""},
		{strings.Replace(cur, "tcp", "udp", 1), "", ""},
		{cur + strings.Repeat(" ", 256<<10), "", ""},
	} {
		calls := 0
		out := RecoveryTraffic(&idx, events, nil, 110, func() []byte {
			calls++
			return []byte(`{"connections":[` + []string{tc.first, tc.next}[calls-1] + `]}`)
		}, nil)
		if out["HQ_IP"] != tc.want || len(out) > 1 || tc.first == cur && calls != 1 {
			t.Fatal(tc.want, out, calls)
		}
	}
}

func TestFrontRecoveryTraffic(t *testing.T) {
	idx := compiler.ReviewIndex{
		Nodes:      map[string]string{"N": "n", "A": "a"},
		Fronts:     map[string]string{"N": "F"},
		Paths:      map[string]map[string]string{"F": {"F": "front:f", "A": "node:a", "B": "standard"}},
		FastFronts: map[string][]string{"F": {"A", "B"}},
		FrontPools: map[string][]string{"F": {"P"}},
		Pools:      map[string]string{"P": "p"},
		Members:    map[string][]string{"p": {"n"}},
	}
	const core = `{"proxies":{"F":{"type":"Fallback","now":"A","all":["A","B"]},"P":{"all":["N"],"now":"N"}}}`
	for _, tc := range []struct {
		mode, old, new, key, want string
		reads                     int
	}{
		{"verified", `"B","F"`, `"A","F"`, "front:f", "both", 2},
		{"same landing", `"N","P"`, `"N","P"`, "landing:front:f", "both", 2},
		{"silent", `"N","P"`, `"N","P"`, "", "", 2},
		{"wrong member", `"A","F"`, `"B","F"`, "", "", 1},
		{"different pool", `"N","other"`, `"N","other"`, "", "", 1},
		{"pinned", `"B","F"`, `"A","F"`, "", "", 0},
		{"reordered", `"B","F"`, `"A","F"`, "", "", 0},
		{"stale", `"B","F"`, `"A","F"`, "", "", 0},
		{"initial", `"B","F"`, `"A","F"`, "", "", 0},
		{"low memory", `"B","F"`, `"A","F"`, "", "", 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			doc := core
			e := MediaEvent{At: 100, From: "standard", To: "node:a"}
			switch tc.mode {
			case "pinned":
				doc = strings.Replace(doc, `"type"`, `"fixed":"A","type"`, 1)
			case "reordered":
				doc = strings.Replace(doc, `["A","B"]`, `["B","A"]`, 1)
			case "stale":
				doc = strings.Replace(doc, `"now":"A"`, `"now":"B"`, 1)
			case "initial":
				e.From = ""
			}
			h := ReviewHealth(idx, []byte(doc))
			h["front_checks"] = map[string]MediaEvent{"front:f": e}
			calls := 0
			out := RecoveryTraffic(&idx, nil, h, 110, func() []byte {
				calls++
				if tc.mode == "low memory" {
					return nil
				}
				n := calls
				if tc.mode == "silent" {
					n = 0
				}
				return []byte(fmt.Sprintf(`{"connections":[
					{"id":"private","start":"1970-01-01T00:01:38Z","metadata":{"type":"HTTP","network":"tcp"},"chains":[%s],"upload":11,"download":%d},
					{"id":"new","start":"1970-01-01T00:01:42Z","metadata":{"type":"HTTP","network":"tcp"},"chains":[%s],"upload":11,"download":%d}]}`, tc.old, n, tc.new, n))
			}, nil)
			if calls != tc.reads || out[tc.key] != tc.want || len(out) > 1 || tc.want == "" && len(out) != 0 {
				t.Fatal(out, calls)
			}
		})
	}
}

func TestSingleFailureHealth(t *testing.T) {
	idx := compiler.ReviewIndex{Nodes: map[string]string{"X": "n"}, Pools: map[string]string{"P": "p"}, Members: map[string][]string{"p": {"n"}}}
	for _, tc := range []struct {
		samples  string
		failures int
	}{
		{`[{"delay":0}]`, 1},
		{`[{"delay":0},{"delay":null}]`, 0},
		{`[{"delay":0},{"delay":0}]`, 2},
		{`[{"delay":0},{}]`, 0},
	} {
		h := ReviewHealth(idx, []byte(`{"proxies":{"P":{"type":"Smart","now":"Smart Auto","all":["X"],"alive":true},"X":{"alive":false,"history":`+tc.samples+`}}}`))
		if h["nodes"].(map[string]health)["n"].Failures != tc.failures || !h["smart_pools"].(map[string]bool)["p"] || h["selected"].(map[string]string)["p"] != "" {
			t.Fatal("wrong snapshot", h)
		}
	}
}

func TestDatagramEvidence(t *testing.T) {
	idx := compiler.ReviewIndex{Targets: map[string]string{"HQ": "HQ_IP"}, Pools: map[string]string{"current": "b", "other": "c"}}
	events := map[string]MediaEvent{"HQ_IP": {From: "REJECT", To: "pool:b", At: 100}}
	row := func(up, down int) string {
		return fmt.Sprintf(`{"id":"private","chains":["node","current","HQ"],"start":"1970-01-01T00:01:41Z","metadata":{"network":"udp","type":"TProxy","destinationIP":"2001:db8::1","destinationPort":"4500"},"upload":%d,"download":%d}`, up, down)
	}
	first := row(16, 0)
	again := row(20, 0)
	both := row(16, 32)
	feedback := DatagramActivity{Reply: true, V6: true}
	for _, tc := range []struct {
		name, a, b string
		want       DatagramActivity
	}{
		{"response", both, "", feedback},
		{"v4", strings.Replace(both, "2001:db8::1", "192.0.2.1", 1), "", DatagramActivity{Reply: true, V4: true}},
		{"dual", both + "," + strings.NewReplacer("private", "second", "2001:db8::1", "192.0.2.1").Replace(both), "", DatagramActivity{Reply: true, V4: true, V6: true}},
		{"waiting", first, again, DatagramActivity{V6: true}},
		{"returned", first, both, feedback},
		{"idle", first, first, DatagramActivity{}},
		{"silent", first, "", DatagramActivity{}},
		{"changed", first, strings.Replace(again, "private", "second", 1), DatagramActivity{}},
		{"foreign", strings.Replace(both, "current", "other", 1), "", DatagramActivity{}},
		{"inner", strings.Replace(both, "TProxy", "Inner", 1), "", DatagramActivity{}},
		{"policy", strings.Replace(both, "4500", "443", 1), "", DatagramActivity{}},
		{"policy-retry", strings.Replace(first, "4500", "443", 1), strings.Replace(again, "4500", "443", 1), DatagramActivity{}},
		{"v4-mapped", strings.Replace(both, "2001:db8::1", "::ffff:192.0.2.1", 1), "", DatagramActivity{Reply: true, V4: true}},
		{"v4-mapped-unspecified", strings.Replace(both, "2001:db8::1", "::ffff:0.0.0.0", 1), "", DatagramActivity{Reply: true}},
		{"rejected-v6-accepted-v4", strings.Replace(both, "4500", "443", 1) + "," + strings.NewReplacer("private", "second", "2001:db8::1", "192.0.2.1").Replace(both), "", DatagramActivity{Reply: true, V4: true}},
		{"retry-reset", again, first, DatagramActivity{}},
		{"boundary", strings.Replace(both, "41Z", "40Z", 1), "", DatagramActivity{}},
		{"oversize", first, again + strings.Repeat(" ", 256<<10), DatagramActivity{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packets := map[string]DatagramActivity{}
			n := 0
			tcp := RecoveryTraffic(&idx, events, nil, 110, func() []byte {
				n++
				return []byte(`{"connections":[` + []string{tc.a, tc.b}[n-1] + `]}`)
			}, packets)
			v, ok := packets["HQ_IP"]
			if v != tc.want || ok != (tc.want != DatagramActivity{}) || len(tcp) != 0 || n > 2 {
				t.Fatal(tcp, packets, n)
			}
			data, _ := json.Marshal(packets)
			if strings.Contains(string(data), "private") || strings.Contains(string(data), "db8") {
				t.Fatal("address retained")
			}
		})
	}
}
