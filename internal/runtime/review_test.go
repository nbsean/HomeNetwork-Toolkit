// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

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

func TestControllerReviewBoundaries(t *testing.T) {
	if ReviewRules([]byte("bad")) != nil || ReviewRules(make([]byte, 1<<20+1)) != nil {
		t.Fatal("unsafe controller response")
	}
	idx := compiler.ReviewIndex{Nodes: map[string]string{"private": "n"}, Pools: map[string]string{"pool": "p"}, Members: map[string][]string{"p": {"n"}}}
	x := ReviewHealth(idx, []byte(`{"proxies":{"private":{"alive":true},"pool":{"now":"private"}}}`))
	b, _ := json.Marshal(x)
	if strings.Contains(string(b), "private") || x["selected"].(map[string]string)["p"] != "n" {
		t.Fatal("bad health mapping")
	}
}

func TestDNSObservedAndReconnect(t *testing.T) {
	idx := compiler.ReviewIndex{Pools: map[string]string{"landing": "pool"}, Targets: map[string]string{"backup": "AI", "guard": "HQ_IP", "Proxies": "PROXY"}}
	id := strings.Join([]string{"12345678", "1234", "1234", "1234", "123456789abc"}, "-")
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
	if res["stale_group"] != "AI" || res["result"] != "resolved" || !res["path"].(dnsPath).Fallback {
		t.Fatal(res)
	}
	b, _ := json.Marshal(res)
	for _, bad := range []string{id, "sensitive-name", "1.1.1.1", "192.0.2.1", "example.org"} {
		if strings.Contains(string(b), bad) {
			t.Fatal("leak")
		}
	}
	if count, ok := ReconnectDNS(idx, "AI", get, func(s string) bool { return s == id }); !ok || count != 1 {
		t.Fatal("valid reconnect")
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
		if _, ok := ReconnectDNS(idx, "AI", get, deny); ok {
			t.Fatal("unsafe reconnect")
		}
	}
	after = item
	group = `{"alive":true,"now":"Proxies"}`
	if _, ok := ReconnectDNS(idx, "AI", get, deny); ok {
		t.Fatal("still in fallback")
	}
}

func TestReviewSharedPoolHealth(t *testing.T) {
	idx := compiler.ReviewIndex{Nodes: map[string]string{"std": "n", "n~low_cost": "n"}, Fronts: map[string]string{"n~low_cost": "cheap"}, Pools: map[string]string{"landing": "p"}, Members: map[string][]string{"p": {"n"}}, Variants: map[string]map[string]string{"p": {"n": "n~low_cost"}}}
	raw := []byte(`{"proxies":{"std":{"alive":true},"n~low_cost":{"alive":false},"cheap":{"alive":false},"landing":{"now":"n~low_cost"}}}`)
	x := ReviewHealth(idx, raw)
	b, _ := json.Marshal(x)
	if !*x["nodes"].(map[string]health)["n"].Alive || *x["per_pool"].(map[string]map[string]health)["p"]["n"].Alive || strings.Contains(string(b), "~") {
		t.Fatal("wrong branch health or alias exposed")
	}
}
