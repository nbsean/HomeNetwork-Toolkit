// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

func TestInspectionRPC(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	old := dirDigest(t, b.etc)
	x := map[string]any{"type": "DOMAIN", "value": "private.example.invalid", "target": "DIRECT"}
	p := map[string]any{"inspect": true, "rules": []any{x, x}, "profile": "standard", "routes": map[string]any{}}
	args := map[string]any{"plan": p}
	z := b.ok("service_rules", args)
	if strings.Contains(js(t, z), "private.example") || !strings.Contains(js(t, z), "duplicate") {
		t.Fatal("bad report")
	}
	p["remove"] = []int{2}
	z = b.ok("service_rules", args)
	if z["dns_changed"] != false || z["remaining"] == nil {
		t.Fatal("bad preview")
	}
	p["remove"] = []int{3}
	b.fail("service_rules", js(t, args), codeInvalidParam)
	if old != dirDigest(t, b.etc) {
		t.Fatal("inspection wrote files")
	}
}

func TestNetworkReviewDoesNotSaveDraftOrEchoDestination(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	doc := minimalIntent()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": doc})
	old := dirDigest(t, b.etc)
	doc["custom_rules"] = []any{map[string]any{"type": "DOMAIN", "value": "review.example.org", "target": "REJECT"}}
	reply := b.ok("network_review", map[string]any{"query": "review.example.org", "draft": doc})
	raw := js(t, reply)
	if strings.Contains(raw, "review.example.org") || !strings.Contains(raw, "REJECT") {
		t.Fatal("unexpected review")
	}
	for _, q := range []string{"https://example.org/path", "snapshot:../test", "service:custom", "service:youtube/path", "service:https://example.org", "bad domain", "::1%eth0"} {
		b.fail("network_review", js(t, map[string]any{"query": q}), codeInvalidParam)
	}
	if old != dirDigest(t, b.etc) {
		t.Fatal("draft changed persistent configuration")
	}
}

func TestReviewPair(t *testing.T) {
	a, b := reviewPair([]byte("a\n200\x1eb\n200\x1e"))
	if string(a) != "a" || string(b) != "b" {
		t.Fatal("framing")
	}
	a, b = reviewPair([]byte("a\n403\x1eb\n200\x1e"))
	if a != nil || string(b) != "b" {
		t.Fatal("status isolation")
	}
	for _, raw := range []string{"a\n200", "x\x1ea\n200\x1eb\n200\x1e"} {
		if a, b := reviewPair([]byte(raw)); a != nil || b != nil {
			t.Fatal("malformed framing")
		}
	}
}

func TestLayeredPreviewIsReadOnly(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	old := dirDigest(t, b.etc)
	r := map[string]any{"type": "DOMAIN", "value": "private.example.invalid", "priority": "normal", "target": "DIRECT"}
	plan := map[string]any{"inspect": true, "compare": true, "layered": true, "rules": []any{r}}
	args := map[string]any{"plan": plan}
	z := b.ok("service_rules", args)
	if z["dns_changed"] != true || z["moves"] == nil || strings.Contains(js(t, z), "private.example.invalid") {
		t.Fatal("unsafe or incomplete preview")
	}
	plan["business"] = true
	plan["parts"] = map[string]any{"downloads": "DIRECT"}
	plan["previous"] = map[string]any{"business": true, "layered": true, "parts": plan["parts"]}
	same := b.ok("service_rules", args)
	if same["dns_changed"] != false || js(t, same["moves"]) != "{}" {
		t.Fatal("wrong comparison baseline")
	}
	plan["previous"] = map[string]any{"business": false, "layered": true}
	if b.ok("service_rules", args)["dns_changed"] != true {
		t.Fatal("missing policy change")
	}
	r["priority"] = "arbitrary"
	b.fail("service_rules", js(t, args), codeInvalidParam)
	r["priority"] = "force"
	r["late"] = true
	b.fail("service_rules", js(t, args), codeInvalidParam)
	if dirDigest(t, b.etc) != old {
		t.Fatal("preview wrote files")
	}
}

func TestDNSCheckBoundaries(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	for _, args := range []string{`{"query":"aaaa:host.lan","dns_probe":true}`, `{"query":"aaaa:example.org&x=1","dns_probe":true}`, `{"query":"host.lan","dns_probe":true}`, `{"query":"192.0.2.1","dns_probe":true}`, `{"query":"example.org","draft":{},"dns_probe":true}`, `{"query":"host.invalid/path","dns_probe":true}`} {
		b.fail("network_review", args, codeInvalidParam)
	}
	for _, args := range []string{`{"group":"AI","confirm":false}`, `{"group":"DIRECT","confirm":true}`, `{"group":"AI","confirm":true,"id":"custom"}`} {
		b.fail("dns_reconnect", args, codeInvalidParam)
	}
}

func TestHeavyReviewBusy(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	old := dirDigest(t, b.etc)
	lock, err := platform.LockHeavy(b.etc)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	b.fail("network_review", `{"query":"example.org"}`, codeBusy)
	b.fail("service_rules", `{"plan":{"inspect":true,"rules":[]}}`, codeBusy)
	if dirDigest(t, b.etc) != old {
		t.Fatal("busy path wrote to disk")
	}
}

func TestSourcePreviewNoURLs(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	d := minimalIntent()
	d["rule_sets"] = []any{map[string]any{"id": "manual", "behavior": "domain", "format": "text", "interval_s": 43200, "url": "https://ruleset.skk.moe/Clash/domainset/download.txt"}}
	r := map[string]any{"type": "RULE-SET", "value": "manual", "target": "LOW_COST"}
	d["custom_rules"] = []any{r}
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": d})
	before := dirDigest(t, b.etc)
	p := map[string]any{"inspect": true, "compare": true, "layered": true, "business": true, "rules": d["custom_rules"]}
	for _, tc := range []struct{ target, want string }{{"LOW_COST", "shared"}, {"DIRECT", "target"}} {
		r["target"] = tc.target
		res := b.ok("service_rules", map[string]any{"plan": p})
		data := js(t, res["sources"])
		if strings.Contains(data, "https") || strings.Contains(data, "manual") || !strings.Contains(data, "sk_download") || !strings.Contains(data, tc.want) {
			t.Fatal("bad summary", data)
		}
	}
	if dirDigest(t, b.etc) != before {
		t.Fatal("preview wrote files")
	}
}

func TestRuleSwitchPreview(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	before := dirDigest(t, b.etc)
	plan := map[string]any{"inspect": true, "compare": true, "rules": []any{}, "business": true, "layered": true, "previous": map[string]any{"disabled": map[string]any{}}, "disabled": map[string]any{"telegram": true, "@downloads": true}}
	params := map[string]any{"plan": plan}
	r := b.ok("service_rules", params)
	if r["dns_changed"] != true || !strings.Contains(js(t, r["exits"]), "telegram") {
		t.Fatal("missing disabled rule")
	}
	plan["disabled"] = map[string]any{"private": true}
	b.fail("service_rules", js(t, params), codeInvalidParam)
	if dirDigest(t, b.etc) != before {
		t.Fatal("preview wrote files")
	}
}

func TestMediaSampleOnce(t *testing.T) {
	idx := compiler.ReviewIndex{Targets: map[string]string{"a": "YOUTUBE", "b": "STREAM", "c": "NETFLIX"}}
	exits := map[string]any{"youtube": true, "stream": true}
	for _, bad := range []bool{false, true} {
		calls := 0
		get := mediaSample(idx, exits, func(path string) []byte {
			calls++
			if calls > 1 {
				return []byte("fresh")
			}
			ps := strings.Split(path, "\x1e")
			if len(ps) != 2 {
				t.Fatal("not batched")
			}
			if bad {
				return []byte("bad\n200\x1e")
			}
			var out string
			for _, p := range ps {
				if p == "/proxies/a" {
					out += "ok\n200\x1e"
				} else if p == "/proxies/b" {
					out += "no\n403\x1e"
				} else {
					t.Fatal("inactive target")
				}
			}
			return []byte(out)
		})
		if a := get("/proxies/a"); bad && a != nil || !bad && string(a) != "ok" || get("/proxies/b") != nil || calls != 1 {
			t.Fatal("invalid batch")
		}
		if string(get("/proxies/a")) != "fresh" || calls != 2 {
			t.Fatal("stale verification")
		}
	}
}

func TestSingleFrontSampleOnce(t *testing.T) {
	idx := compiler.ReviewIndex{FastFronts: map[string][]string{"a": {"f"}}}
	for _, body := range []string{"initial\x1e", "initial\x1esecond", "initial\n200\x1e", strings.Repeat("x", 65537)} {
		calls := 0
		get := frontSample(idx, func(path string) []byte {
			calls++
			if calls == 1 {
				return []byte(body)
			}
			return []byte("fresh")
		})
		if get("/proxies/a") != nil || calls != 1 || string(get("/proxies/a")) != "fresh" || calls != 2 {
			t.Fatal("bad single response or stale retry")
		}
	}
	calls := 0
	get := frontSample(idx, func(path string) []byte {
		calls++
		if path != "/proxies/a" {
			t.Fatal(path)
		}
		if calls == 1 {
			return []byte("initial")
		}
		return []byte("fresh")
	})
	if calls != 1 || string(get("/proxies/a")) != "initial" || calls != 1 {
		t.Fatal("missing or duplicate initial read", calls)
	}
	if string(get("/proxies/a")) != "fresh" || calls != 2 {
		t.Fatal("stale verification", calls)
	}
}

func TestFrontSampleOnce(t *testing.T) {
	idx := compiler.ReviewIndex{FastFronts: map[string][]string{"a": {"first"}, "b": {"second"}}}
	for _, bad := range []string{"", "truncated", "oversized"} {
		calls := 0
		get := frontSample(idx, func(path string) []byte {
			calls++
			if calls > 1 {
				if path != "/proxies/a" && path != "/proxies/b" {
					t.Fatal("unexpected verification", path)
				}
				return []byte("fresh")
			}
			if bad == "truncated" {
				return []byte("ok\n200\x1e")
			}
			var out string
			for _, p := range strings.Split(path, "\x1e") {
				switch p {
				case "/proxies/a":
					if bad == "oversized" {
						out += strings.Repeat("x", 65537)
					}
					out += "ok\n200\x1e"
				case "/proxies/b":
					out += "no\n403\x1e"
				default:
					t.Fatal("wrong path", p)
				}
			}
			return []byte(out)
		})
		a, b := get("/proxies/a"), get("/proxies/b")
		if calls != 1 || b != nil || bad != "" && a != nil || bad == "" && string(a) != "ok" {
			t.Fatal("invalid batch", bad, calls)
		}
		if string(get("/proxies/b")) != "fresh" || string(get("/proxies/a")) != "fresh" || calls != 3 {
			t.Fatal("stale verification")
		}
	}
}

func TestServiceErrors(t *testing.T) {
	for rc, want := range map[int]string{6: "dns", 7: "connect", 28: "timeout", 35: "tls", 60: "certificate"} {
		if runtime.ServiceError(rc) != want {
			t.Fatal(rc)
		}
	}
}

func TestServiceGroup(t *testing.T) {
	off, routes := map[string]any{}, map[string]any{}
	doc := map[string]any{"general": map[string]any{"disabled_rules": off}, "service_routes": routes}
	if serviceGroup(doc, "stream") != "STREAM" {
		t.Fatal("missing default")
	}
	routes["spotify"] = "DIRECT"
	if serviceGroup(doc, "stream") != "" {
		t.Fatal("dormant group")
	}
	routes["spotify"] = "YOUTUBE"
	if serviceGroup(doc, "stream") != "YOUTUBE" {
		t.Fatal("override")
	}
	off["spotify"] = true
	if serviceGroup(doc, "stream") != "" {
		t.Fatal("disabled rule")
	}
}

func diagnosticFixture(t *testing.T) (compiler.Paths, compiler.Mode) {
	t.Helper()
	root := t.TempDir()
	paths := compiler.Paths{Staging: root, ConfigDir: root}
	put := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	put("meminfo", "MemTotal: 131072 kB\nMemAvailable: 51200 kB\n")
	t.Setenv("HOMENET_PROC_MEMINFO", filepath.Join(root, "meminfo"))
	put(compiler.ConfigName, "checked")
	put("applied.json", js(t, compiler.Manifest{
		SchemaVersion: 1, GenerationID: "g4-20260701T010203Z-1234abcd",
		IntentSHA256: "saved", ConfigSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("checked"))),
	}))
	md := compiler.Mode{Kind: compiler.ModeV4, IntentSHA256: "saved"}
	md.Intent.Doc = map[string]any{"service_routes": map[string]any{"spotify": "YOUTUBE"}}
	return paths, md
}

func TestDNSReviewGeneration(t *testing.T) {
	for _, mode := range []string{"applied", "pending", "changed", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			paths, md := diagnosticFixture(t)
			switch mode {
			case "pending":
				md.SecretsSHA256 = "new"
			case "unknown":
				paths.Staging = t.TempDir()
			}
			queries, snapshots := 0, 0
			r := checkDNS(paths, md, "example.org", true, func(path string) []byte {
				switch path {
				case "/dns/query?name=example.org&type=AAAA":
					queries++
					if mode == "changed" {
						if err := os.WriteFile(compiler.ConfigPath(paths.ConfigDir), []byte("changed"), 0600); err != nil {
							t.Fatal(err)
						}
					}
					return []byte(`{"Status":0,"Answer":[{"Type":28,"Data":"2001:db8::1"}]}`)
				case "/connections":
					snapshots++
					return []byte(fmt.Sprintf(`{"connections":[{"id":"private","metadata":{"network":"tcp","type":"Inner","destinationIP":"1.1.1.1","destinationPort":"443"},"chains":["DIRECT"],"upload":%d,"download":%d}]}`, snapshots, snapshots))
				}
				t.Fatal(path)
				return nil
			})
			if queries != 1 || r["result"] != "resolved" || (r["path"] != nil) != (mode == "applied") ||
				(r["incomplete"] == true) != (mode != "applied") || r["stale_group"] != nil ||
				(mode == "pending" || mode == "unknown") && snapshots != 0 || strings.Contains(js(t, r), "private") {
				t.Fatal(r, queries, snapshots)
			}
		})
	}
}

// A saved assignment is not proof that a failed request used the
// guarded group, even if the controller has a group with the same name.
func TestServiceUnconfirmedRoute(t *testing.T) {
	paths, md := diagnosticFixture(t)
	if err := os.WriteFile(filepath.Join(paths.ConfigDir, "curl"), []byte("#!/bin/sh\nprintf '000|200|0.012|0|127.0.0.1|2222'\nexit 35\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", paths.ConfigDir)
	var youtube string
	for name, key := range compiler.IndexForReview(md.Intent.Doc).Targets {
		if key == "YOUTUBE" {
			youtube = name
		}
	}
	if youtube == "" {
		t.Fatal("missing fixture target")
	}
	ep := policy.Endpoints{MixedConnectHost: "127.0.0.1", MixedPort: 1}
	for _, key := range []string{"pending", "saved"} {
		md.IntentSHA256 = key
		get := func(path string) []byte {
			switch path {
			case "service-sample":
				return nil
			case "/proxies":
				return []byte(fmt.Sprintf(`{"proxies":{%q:{"type":"Fallback","all":["REJECT","pool"],"now":"REJECT"}}}`, youtube))
			case "/dns/query?name=open.spotify.com&type=A":
				return []byte(`{"Status":0,"Answer":[{"Type":1,"Data":"192.0.2.1"}]}`)
			}
			t.Fatal(path)
			return nil
		}
		result := checkService(context.Background(), ep, "stream", paths, md, get)
		if key == "pending" && result["observation"] != "generation" || key == "saved" && result["observation"] != "no_match" {
			t.Fatalf("wrong observation %s: %v", key, result)
		}
		if result["phase"] != "tls" || result["group_state"] != nil || result["match"] != nil || result["dns"] != "resolved" {
			t.Errorf("%s: stale rejection masked TLS failure: %v", key, result)
		}
	}
}

func TestFiveRecoveryTargets(t *testing.T) {
	cfg := map[string]any{"fast_recovery": true}
	g := map[string]any{"media_exits": map[string]any{"youtube": true, "stream": true, "netflix": true}}
	doc := map[string]any{"sensitive": map[string]any{"ai": cfg, "hq_ip": cfg}}
	exits := recoveryTargets(g, doc)
	idx := compiler.ReviewIndex{Targets: map[string]string{"a": "YOUTUBE", "b": "STREAM", "c": "NETFLIX", "d": "AI", "e": "HQ_IP"}}
	calls := 0
	get := mediaSample(idx, exits, func(path string) []byte {
		calls++
		ps := strings.Split(path, "\x1e")
		if len(ps) > 3 {
			t.Fatal("batch exceeded")
		}
		if len(ps) == 1 {
			return []byte("fresh")
		}
		var out string
		for _, p := range ps {
			out += p + "\n200\x1e"
		}
		return []byte(out)
	})
	for k := range idx.Targets {
		p := "/proxies/" + k
		if string(get(p)) != p {
			t.Fatal("missing", p)
		}
	}
	if calls != 2 || string(get("/proxies/a")) != "fresh" {
		t.Fatal(calls)
	}
	g["network_preset"] = "weak"
	if len(recoveryTargets(g, doc)) != 5 {
		t.Fatal("weak preset dropped explicitly enabled groups")
	}
	delete(cfg, "fast_recovery")
	if len(recoveryTargets(g, doc)) != 3 {
		t.Fatal("implicit acceleration")
	}
}

func TestFrontCapacity(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"a": {"x"}},
		FrontPools: map[string][]string{"a": {"p"}},
	}
	for _, c := range []struct {
		first, second         int
		free, parallel, light bool
	}{
		{0, 45000, false, false, false},
		{30719, 45000, false, false, false},
		{30720, 32767, true, false, false},
		{32767, 0, true, false, false},
		{32767, 32768, true, false, true},
		{32767, 45000, true, false, true},
		{32768, 0, false, false, true},
		{40959, 0, false, false, true},
		{40960, 0, false, true, false},
	} {
		calls, released := 0, 0
		p, l, _ := frontCapacity(idx, func() int {
			calls++
			if released == 0 {
				return c.first
			}
			return c.second
		}, func() { released++ })
		if p != c.parallel || l != c.light || c.free != (released == 1) || released > 1 || calls != 1+released {
			t.Fatal(c, p, l, calls, released)
		}
	}
	skip := func() {
		t.Helper()
		if p, l, idle := frontCapacity(idx, func() int { return 32000 }, func() { t.Fatal("ineligible release") }); p || l || idle {
			t.Fatal("ineligible local read")
		}
	}
	idx.Weak = true
	skip()
	idx.Weak = false
	idx.FrontPools["a"] = []string{"p", "q"}
	skip()
	idx.FrontPools["a"] = []string{"p"}
	idx.FastFronts["b"] = []string{"y"}
	idx.FastFronts["c"] = []string{"z"}
	skip()
}

func TestFrontBurstHeadroom(t *testing.T) {
	var calls, reads, kb int
	get := burstReader(func() int { reads++; return kb }, func(path string) []byte {
		calls++
		return []byte(path)
	})
	if string(get("front-burst")) != "front-burst" || string(get("/proxies/A")) != "/proxies/A" || reads != 0 || calls != 2 {
		t.Fatal("unexpected additional work", reads, calls)
	}
	for _, kb = range []int{0, 24575, 32767, 32768, 40960} {
		calls, reads = 0, 0
		if (get("front-burst-end") != nil) != (kb >= 32768) || reads != 1 || (calls != 0) != (kb >= 32768) {
			t.Fatal("end read crossed memory guard", kb, reads, calls)
		}
	}
}

func TestFrontWaitReady(t *testing.T) {
	idx := compiler.ReviewIndex{
		FastFronts: map[string][]string{"a": {"x"}},
		FrontPools: map[string][]string{"a": {"p"}},
	}
	for _, c := range []struct {
		before, end int
		reads, want int
	}{
		{0, 46080, 0, 20},
		{24575, 46080, 0, 20},
		{24576, 32767, 1, 20},
		{29984, 32768, 1, 23},
		{30004, 46080, 1, 23},
		{32767, 0, 1, 20},
		{32767, 32768, 1, 23},
	} {
		p, l, allowed := frontCapacity(idx, func() int { return c.before }, func() {})
		if p || l {
			t.Fatal("previous worker received extra permissions", c)
		}
		reads := 0
		free := func() int { reads++; return c.end }
		for _, rc := range []int{0, 10, 11, 12, 21, 22, 23, 30, 31, 32} {
			if idleFrontDelay(rc, allowed, free) != rc || reads != 0 {
				t.Fatal("changed ongoing work", rc, reads)
			}
		}
		if got := idleFrontDelay(20, allowed, free); got != c.want || reads != c.reads {
			t.Fatal(c, got, reads)
		}
	}
}

func TestMediaSnapshotBounded(t *testing.T) {
	p := compiler.Paths{RunDir: t.TempDir()}
	st := loadMedia(p, "one", "")
	st.Budgets["front:a"] = runtime.MediaBudget{Quiet: 5, Seen: 80, Due: 83, Water: 20, Other: 11}
	if !saveMedia(p, st) {
		t.Fatal("failed to store short observation")
	}
	fi, err := os.Stat(mediaFile(p))
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("snapshot is not private")
	}
	if len(loadMedia(p, "two", "").Budgets) != 0 {
		t.Fatal("stale observation survived a configuration change")
	}
	st.Generation = strings.Repeat("X", 4096)
	if saveMedia(p, st) {
		t.Fatal("accepted oversize snapshot")
	}
	if loadMedia(p, "one", "").Budgets["front:a"] != st.Budgets["front:a"] {
		t.Fatal("failed write replaced valid snapshot")
	}
}

func TestSerialPeerDelay(t *testing.T) {
	for _, mode := range []string{"paired", "future", "old", "no-clock", "expired", "parallel", "no-memory", "weak", "not-rejected", "pinned", "shared", "shared-pool", "in-progress", "pending-landing", "not-ready", "multi-pool", "not-direct", "no-switch"} {
		idx := compiler.ReviewIndex{
			Weak:       mode == "weak",
			FastFronts: map[string][]string{"A": {"REJECT", "a"}, "B": {"b", "DIRECT"}},
			FrontPools: map[string][]string{"A": {"pa"}, "B": {"pb"}},
			Paths: map[string]map[string]string{
				"A": {"A": "front:a", "a": "node:a", "REJECT": "REJECT"},
				"B": {"B": "front:b", "b": "node:b", "DIRECT": "DIRECT"},
			},
		}
		a := runtime.MediaBudget{Switch: "REJECT", Due: 111}
		b := runtime.MediaBudget{Suspect: "lb", Due: 97}
		e := runtime.MediaEvent{To: "node:b", Recheck: "pending"}
		switch mode {
		case "future":
			b.Due = 101
		case "old":
			b.Due = 87
		case "no-clock":
			b.Due = 0
		case "expired":
			a.Due = 104
		case "not-rejected":
			a.Switch = "DIRECT"
		case "pinned":
			e.To = ""
		case "shared":
			e.To, idx.Paths["B"]["b"] = "node:a", "node:a"
		case "shared-pool":
			idx.FrontPools["B"] = []string{"pa"}
		case "in-progress":
			b.Tried = 1
		case "pending-landing":
			b.Pending = 1
		case "not-ready":
			e.Recheck = ""
		case "multi-pool":
			idx.FrontPools["B"] = []string{"pb", "pc"}
		case "not-direct":
			idx.FastFronts["B"][1] = "standard"
		}
		st := mediaState{
			Fronts:  map[string]runtime.MediaEvent{"front:a": {To: "node:a"}, "front:b": e},
			Budgets: map[string]runtime.MediaBudget{"front:a": a, "front:b": b},
		}
		code := mediaDelay(idx, st, mode == "parallel", mode != "parallel" && mode != "no-memory", mode != "no-switch", 100, 104)
		if (code == 33) != (mode == "paired") {
			t.Fatal(mode, code)
		}
	}
}

func TestMediaDelay(t *testing.T) {
	low := mediaState{Budgets: map[string]runtime.MediaBudget{"front:a": {Due: 103}}}
	if got := mediaDelay(compiler.ReviewIndex{}, low, false, false, false, 100, 103); got != 10 {
		t.Fatal("extra wake below memory threshold", got)
	}
	if got := mediaDelay(compiler.ReviewIndex{}, low, false, true, true, 100, 103); got != 30 {
		t.Fatal("ordinary transition used up the overdue handoff", got)
	}
	// A pending landing and a full transition must not hide a timed
	// recovery. The init script grants at most one overdue handoff.
	low.Budgets["front:a"] = runtime.MediaBudget{Due: 103, Pending: 1}
	if got := mediaDelay(compiler.ReviewIndex{}, low, false, true, true, 100, 103); got != 32 {
		t.Fatal("serial transition hid overdue recovery", got)
	}
	for _, c := range []struct {
		light bool
		end   int64
	}{{false, 103}, {true, 102}} {
		if got := mediaDelay(compiler.ReviewIndex{}, low, false, c.light, true, 100, c.end); got != 30 {
			t.Fatal("unexpected overdue handoff", got)
		}
	}
	for _, tc := range []struct {
		key            string
		weak, parallel bool
		due            int64
		suspect        string
		want           int
	}{
		{"front:a", false, false, 100, "", 10},
		{"front:a", false, false, 101, "", 32},
		{"front:a", false, false, 103, "", 32},
		{"front:a", false, false, 104, "", 11},
		{"front:a", false, false, 105, "", 12},
		{"front:a", false, false, 106, "", 10},
		{"front:a", false, false, 103, "landing", 11},
		{"front:a", true, false, 103, "", 10},
		{"front:a", false, true, 103, "", 11},
		{"youtube", false, false, 103, "", 10},
	} {
		st := mediaState{Budgets: map[string]runtime.MediaBudget{tc.key: {Due: tc.due, Suspect: tc.suspect}}}
		if got := mediaDelay(compiler.ReviewIndex{Weak: tc.weak}, st, tc.parallel, !tc.parallel, false, 100, 103); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func TestRecoveryBodyAndWorkerDelay(t *testing.T) {
	for raw, want := range map[string]string{
		"{\"delay\":10}\n200":  "{\"delay\":10}",
		"{\"delay\":10}\n504":  "timeout",
		"secret response\n503": "failed",
		"secret response\n404": "",
		"secret response\n000": "",
		"timeout\n504\n401":    "",
		"":                     "",
	} {
		if got := string(recoveryBody([]byte(raw))); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	for _, test := range []struct {
		code string
		wait int
	}{
		{"front_ok", 30}, {"checked", 30}, {"timeout_retry", 10}, {"timeout", 0}, {"front", 0},
	} {
		st := mediaState{Events: map[string]runtime.MediaEvent{"HQ_IP": {Recheck: test.code}}, Budgets: map[string]runtime.MediaBudget{"HQ_IP": {Tried: 4, Due: 112, Seen: 100}}}
		if got := mediaDelay(compiler.ReviewIndex{Weak: true}, st, false, false, false, 100, 101); got != test.wait {
			t.Fatal(test, got)
		}
		if got := mediaDelay(compiler.ReviewIndex{Weak: true}, st, false, false, false, 101, 102); got == 30 {
			t.Fatal("stale wakeup")
		}
	}
}

func TestRecoverySummaryAndRemainingTime(t *testing.T) {
	st := mediaState{
		Fronts:  map[string]runtime.MediaEvent{"front:a": {At: 72, To: "REJECT"}},
		Budgets: map[string]runtime.MediaBudget{"front:a": {Due: 115, Tried: 3}, "orphan": {Tried: 1}},
	}
	q := recoverySummary(st, 100)
	info := q["front:a"].(map[string]any)
	if len(q) != 1 || len(info) != 3 || info["wait"] != int64(15) || info["rejected_for"] != int64(28) {
		t.Fatal(q)
	}
	st.Budgets["front:a"] = runtime.MediaBudget{Quiet: 1, Seen: 93, Due: 101}
	if mediaDelay(compiler.ReviewIndex{}, st, true, false, false, 100, 100) != 11 {
		t.Fatal("late first byte")
	}
}

func TestMediaCoreRestart(t *testing.T) {
	p := compiler.Paths{RunDir: t.TempDir()}
	st := loadMedia(p, "gen", "32:777")
	st.Budgets["front:a"] = runtime.MediaBudget{Due: 42, Switch: "REJECT"}
	st.Fronts = map[string]runtime.MediaEvent{"front:a": {From: "standard", To: "node:a", At: 40}}
	st.Watch.Paths = map[string]runtime.FlowSample{"AI": {Tag: 3, At: 40, Waiting: true}}
	st.Watch.Incident = "stalled"
	st.Watch.Cooldown = time.Now().Unix() + 80
	st.Events["AI"] = runtime.MediaEvent{To: "REJECT"}
	if !saveMedia(p, st) {
		t.Fatal("cannot save snapshot")
	}
	if len(loadMedia(p, "gen", "32:777").Budgets) != 1 {
		t.Fatal("same process lost budget")
	}
	for _, identity := range []string{"32:999", "33:777", ""} {
		got := loadMedia(p, "gen", identity)
		if len(got.Budgets) != 0 || len(got.Events) != 0 || len(got.Fronts) != 0 || len(got.Watch.Paths) != 0 || got.Watch.Incident != "" || got.Watch.Cooldown != st.Watch.Cooldown {
			t.Fatal("restart reused evidence or waived cooldown")
		}
	}
}

func TestSerializedRecoveryDeadline(t *testing.T) {
	for _, mode := range []string{"serial", "serial2", "parallel", "healthy", "too-low", "weak", "early", "clock", "normal", "only-one", "first", "handoff", "pending"} {
		idx := compiler.ReviewIndex{FastFronts: map[string][]string{"A": {"REJECT", "a"}, "B": {"b", "DIRECT"}}}
		e := runtime.MediaEvent{To: "REJECT", At: 65}
		b := runtime.MediaBudget{Due: 113, Tried: 4}
		now, end := int64(100), int64(104)
		want := 0
		switch mode {
		case "serial":
			want = 49
		case "serial2":
			e.To = "DIRECT"
			b.Due = 117
			want = 53
		case "healthy":
			e.To = "node:a"
		case "weak":
			idx.Weak = true
		case "early":
			b.Due = 120
		case "clock":
			end = 99
		case "normal":
			b.Due = 108
			want = 10
		case "only-one":
			delete(idx.FastFronts, "B")
		case "first":
			b.Tried = 0
		case "handoff":
			want = 30
		case "pending":
			b.Pending = 1
			want = 10
		}
		st := mediaState{Fronts: map[string]runtime.MediaEvent{"front:a": e}, Budgets: map[string]runtime.MediaBudget{"front:a": b}}
		got := mediaDelay(idx, st, mode == "parallel", mode != "too-low" && mode != "parallel", mode == "handoff", now, end)
		if got != want {
			t.Errorf("%s: got %d, want %d", mode, got, want)
		}
	}
}

func TestServiceObservationLimits(t *testing.T) {
	paths, md := diagnosticFixture(t)
	if err := os.WriteFile(filepath.Join(paths.ConfigDir, "curl"), []byte("#!/bin/sh\n/bin/sleep 0.18\nprintf '204|200|0.012|0.02|127.0.0.1|2222'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", paths.ConfigDir)
	ep := policy.Endpoints{MixedConnectHost: "127.0.0.1", MixedPort: 1}
	for _, limit := range []string{"table", "no_match", "unavailable", "memory"} {
		if limit == "memory" {
			if err := os.WriteFile(filepath.Join(paths.ConfigDir, "meminfo"), []byte("MemTotal: 131072 kB\nMemAvailable: 39936 kB\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		reads := 0
		r := checkService(context.Background(), ep, "youtube", paths, md, func(path string) []byte {
			reads++
			switch limit {
			case "table":
				return []byte{}
			case "no_match":
				return []byte(`{"connections":[]}`)
			}
			return nil
		})
		if r["http"] != 204 || r["match"] != nil || r["observation"] != limit || reads > 2 || limit == "memory" && reads > 0 {
			t.Fatal(limit, reads, r)
		}
	}
}
