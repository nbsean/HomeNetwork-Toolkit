// SPDX-License-Identifier: GPL-3.0-or-later
package runtime

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

func switchingDNSIndex() compiler.ReviewIndex {
	return compiler.ReviewIndex{
		Targets:  map[string]string{"AIGroup": "AI", "HQGroup": "HQ_IP", "daily": "PROXY"},
		Nodes:    map[string]string{"X": "x", "Y": "y", "Y-alt": "y"},
		Pools:    map[string]string{"First": "a", "Second": "b"},
		Members:  map[string][]string{"a": {"x"}, "b": {"y"}},
		Variants: map[string]map[string]string{"b": {"y": "Y-alt"}},
	}
}

func switchDNSRow(id int, chain ...string) string {
	path, _ := json.Marshal(chain)
	return fmt.Sprintf(`{"id":%q,"metadata":{"network":"tcp","type":"Inner","destinationIP":"1.1.1.1","destinationPort":"443"},"chains":%s,"upload":10,"download":10}`, testConnectionID(id), path)
}

// Only an actual change or a pending retry may scan local connections.
// A private rule bound to the pool itself, another group or a user-selected
// resolver must remain usable, even when a parent is now rejecting.
func TestSensitiveDNSSwitch(t *testing.T) {
	for _, tc := range []struct {
		key, name, order, tail string
	}{
		{"AI", "AIGroup", `["REJECT","First","Second"]`, "REJECT"},
		{"HQ_IP", "HQGroup", `["First","Second","daily"]`, "daily"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			idx := switchingDNSIndex()
			cfg := map[string]any{"fast_recovery": true, "pools": []any{"a", "b"}, "fail_closed": tc.tail == "REJECT"}
			if tc.tail == "daily" {
				cfg["fallback"] = "PROXY"
			}
			exits := map[string]any{strings.ToLower(tc.key): cfg}
			events := map[string]MediaEvent{}
			var now, row string
			reads := 0
			get := func(path string) []byte {
				switch path {
				case "/proxies/" + tc.name:
					return []byte(fmt.Sprintf(`{"type":"Fallback","all":%s,"now":%q,"alive":%t}`, tc.order, now, now != "REJECT"))
				case "/connections":
					reads++
					return []byte(`{"connections":[` + row + `]}`)
				}
				t.Fatal("unexpected probe", path)
				return nil
			}
			newer := switchDNSRow(2, "Y-alt", "Second", tc.name)
			older := switchDNSRow(1, "X", "First", tc.name)
			keep := []string{
				switchDNSRow(3, "X", "First"),
				switchDNSRow(4, "X", "First", "other"),
				switchDNSRow(5, "X", "First", "daily"),
				switchDNSRow(6, "X", "unknown", tc.name),
				switchDNSRow(7, "DIRECT", "First", tc.name),
				switchDNSRow(8, "Y", "First", tc.name),
				switchDNSRow(9, "Y", "Second", tc.name),
				switchDNSRow(10, "X", "daily", "First", tc.name),
				strings.Replace(switchDNSRow(11, "X", "First", tc.name), "Inner", "HTTP", 1),
				strings.Replace(switchDNSRow(12, "X", "First", tc.name), "1.1.1.1", "192.0.2.5", 1),
				strings.Replace(switchDNSRow(13, "X", "First", tc.name), `"download":10`, `"download":0`, 1),
			}
			var closed []string
			closeOne := func(id string) bool { closed = append(closed, id); return true }
			tick := func(at int64) { ObserveMedia(idx, nil, false, exits, events, nil, at, get, closeOne) }
			now, row = "First", older
			tick(1)
			now, row = "Second", strings.Join(append(keep, older, newer), ",")
			tick(2)
			if !slices.Equal(closed, []string{testConnectionID(1)}) {
				t.Fatalf("pool handoff closed %d, expected only first pool", len(closed))
			}
			now, row = tc.tail, strings.Join(append(keep, newer), ",")
			if now == "daily" {
				row += "," + switchDNSRow(14, "X", "First", "daily", tc.name)
			}
			tick(3)
			if !slices.Equal(closed, []string{testConnectionID(1), testConnectionID(2)}) {
				t.Fatal("guard or fallback handoff")
			}
			now, row = "First", older
			if tc.tail == "daily" {
				row += "," + switchDNSRow(15, "X", "First", "daily", tc.name)
			}
			tick(4)
			for i := int64(5); i <= 104; i++ {
				tick(i)
			}
			want := []string{testConnectionID(1), testConnectionID(2)}
			if tc.tail == "daily" {
				want = append(want, testConnectionID(15))
			}
			if !slices.Equal(closed, want) || reads != 4 || events[tc.key].Retry {
				t.Fatal("fallback cleanup or idle cost", len(closed), reads, events)
			}
		})
	}
}

func TestSensitiveDNSRevalidation(t *testing.T) {
	idx := switchingDNSIndex()
	old := switchDNSRow(1, "X", "First", "HQGroup")
	const selected = `{"type":"Fallback","all":["First","Second","daily"],"now":"Second","alive":true}`
	var after string
	reads := 0
	get := func(path string) []byte {
		switch path {
		case "/connections":
			reads++
			row := old
			if reads == 1 {
				row = strings.ReplaceAll(row, ":10", ":1")
			}
			return []byte(`{"connections":[` + row + `]}`)
		case "/dns/query?name=example.org&type=A":
			return []byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"}]}`)
		case "/proxies/HQGroup":
			if reads == 0 {
				return []byte(selected)
			}
			return []byte(after)
		}
		t.Fatal(path)
		return nil
	}
	after = selected
	cfg := map[string]any{"pools": []any{"a", "b"}, "fail_closed": false}
	res := ProbeDNS(idx, "example.org", get)
	if res["reused"] != true || res["stale_group"] != "HQ_IP" {
		t.Fatal("reused old pool not diagnosed")
	}
	for _, after = range []string{
		strings.Replace(selected, `"First","Second"`, `"Second","First"`, 1),
		strings.Replace(selected, `"First","Second","daily"`, `"REJECT","First","Second"`, 1),
		strings.Replace(selected, "Fallback", "Selector", 1),
		strings.Replace(selected, `"alive":true`, `"fixed":"Second","alive":true`, 1),
		strings.Replace(selected, `"now":"Second"`, `"now":"First"`, 1),
		strings.Replace(selected, `"First","Second"`, `"First"`, 1),
		strings.Replace(selected, "true", "false", 1),
		`{"type":"Fallback","now":"Second","alive":true}`,
		`{"type":"Fallback","now":"REJECT"}`,
		"{}",
	} {
		reads = 0
		if n, ok := ReconnectDNS(idx, "HQ_IP", cfg, get, func(string) bool { t.Fatal("unverified handoff"); return false }); ok || n != 0 {
			t.Fatal("changed selector passed validation")
		}
	}
	reads, after = 0, selected
	drift := map[string]any{"pools": []any{"b", "a"}, "fail_closed": false}
	if n, ok := ReconnectDNS(idx, "HQ_IP", drift, get, func(string) bool { t.Fatal("drifted group"); return false }); n != 0 || ok || reads != 0 {
		t.Fatal("mismatch should stop before reading connections")
	}
	if n, ok := ReconnectDNS(idx, "HQ_IP", cfg, get, func(s string) bool { return s == testConnectionID(1) }); !ok || n != 1 || reads != 1 {
		t.Fatal("ordered handoff failed", n, ok, reads)
	}
}

func TestNamedExitDNSAutomaticOnly(t *testing.T) {
	idx := switchingDNSIndex()
	const key = "exit:music"
	idx.Targets["music"] = key
	idx.FlowParents = map[string][]string{"music": {"REJECT", "First", "Second"}}
	cfg := map[string]any{"fast_recovery": true, "members": []any{"pool:a", "pool:b"}, "fail_closed": true}
	exits := map[string]any{key: cfg}
	events := map[string]MediaEvent{key: {To: "pool:a", At: 10}}
	reads, closed := 0, 0
	order := `["REJECT","First","Second"]`
	get := func(path string) []byte {
		switch path {
		case "/proxies/music":
			return []byte(`{"type":"Fallback","alive":true,"now":"Second","all":` + order + `}`)
		case "/connections":
			reads++
			return []byte(`{"connections":[` + switchDNSRow(1, "X", "First", "music") + `]}`)
		}
		t.Fatal(path)
		return nil
	}
	closeOne := func(string) bool { closed++; return true }
	tick := func() { ObserveMedia(idx, nil, false, exits, events, nil, 20, get, closeOne) }
	tick()
	if closed != 0 || reads != 0 {
		t.Fatal("opted-out group")
	}
	idx.FastExits = []string{key}
	order = `["REJECT","Second","First"]`
	tick()
	if closed != 0 || reads != 0 {
		t.Fatal("drifted group")
	}
	order = `["REJECT","First","Second"]`
	tick()
	tick()
	if n, ok := ReconnectDNS(idx, key, cfg, get, closeOne); n > 0 || ok || closed != 1 || reads != 1 || events[key].Retry {
		t.Fatal("automatic scope or repeated cleanup", reads, closed)
	}
}

func TestNamedDNSReadOnlyEvidence(t *testing.T) {
	const key = "exit:music"
	const status = `{"type":"Fallback","all":["REJECT","First","Second"],"now":"Second","alive":true}`
	rows := switchDNSRow(1, "X", "First", "music")
	for _, tc := range []struct {
		mode, selection, observed, current string
	}{
		{"manual", status, rows, "pool:b"},
		{"fast", status, rows, "pool:b"},
		{"reject", strings.Replace(status, `"now":"Second"`, `"now":"REJECT"`, 1), rows, "REJECT"},
		{"daily", `{"type":"Fallback","all":["First","Second","daily"],"now":"daily","alive":true}`, rows, "PROXY"},
		{"fixed", strings.Replace(status, `"type"`, `"fixed":"Second","type"`, 1), rows, ""},
		{"guard", strings.Replace(status, `"REJECT",`, "", 1), rows, ""},
		{"reordered", strings.Replace(status, `"First","Second"`, `"Second","First"`, 1), rows, ""},
		{"same", strings.Replace(status, `"now":"Second"`, `"now":"First"`, 1), rows, ""},
		{"mixed", status, rows + "," + switchDNSRow(2, "Y-alt", "Second", "music"), ""},
		{"foreign", status, switchDNSRow(1, "X", "daily", "music"), ""},
		{"stale-pool", status, switchDNSRow(1, "Y", "First", "music"), ""},
		{"no-live-selection", strings.Replace(status, "true", "false", 1), rows, ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			idx := switchingDNSIndex()
			idx.Targets["music"] = key
			idx.FlowParents = map[string][]string{"music": {"REJECT", "First", "Second"}}
			if tc.mode == "daily" {
				idx.FlowParents["music"] = []string{"First", "Second", "daily"}
			}
			if tc.mode == "fast" {
				idx.FastExits = []string{key}
			}
			snapshots, queries, statusReads := 0, 0, 0
			got := ProbeDNSFamily(idx, "test.invalid", true, func(path string) []byte {
				switch path {
				case "/connections":
					snapshots++
					body := tc.observed
					if snapshots == 1 {
						body = strings.ReplaceAll(body, ":10", ":1")
					}
					return []byte(`{"connections":[` + body + `]}`)
				case "/dns/query?name=test.invalid&type=AAAA":
					queries++
					return []byte(`{"Status":0,"Answer":[{"Type":28,"Data":"2001:db8::1"}]}`)
				case "/proxies/music":
					statusReads++
					return []byte(tc.selection)
				default:
					t.Fatal("unexpected request", path)
					return nil
				}
			})
			if got["result"] != "resolved" || snapshots != 2 || queries != 1 || statusReads > 1 {
				t.Fatal("query budget", got, snapshots, queries, statusReads)
			}
			if tc.current != "" {
				if got["stale_group"] != key || got["current_member"] != tc.current || got["observed_member"] != "pool:a" {
					t.Fatal(got)
				}
			} else if got["stale_group"] != nil || got["current_member"] != nil || got["observed_member"] != nil {
				t.Fatal("unexpected attribution", got)
			}
			raw, _ := json.Marshal(got)
			for _, private := range []string{"First", "Second", "1.1.1.1", "test.invalid", testConnectionID(1)} {
				if strings.Contains(string(raw), private) {
					t.Fatal("private data exposed")
				}
			}
		})
	}
}

func TestTwoFrontRecoveryObservation(t *testing.T) {
	idx := switchingDNSIndex()
	idx.FastFronts = map[string][]string{"F": {"REJECT", "F1"}, "G": {"G1", "daily"}}
	idx.Paths = map[string]map[string]string{
		"F": {"F": "front:a", "REJECT": "REJECT", "F1": "node:f"},
		"G": {"G": "front:b", "daily": "standard", "G1": "node:g"},
	}
	idx.FrontPools = map[string][]string{"F": {"First"}, "G": {"Second"}}
	idx.Fronts = map[string]string{"X": "F", "Y-alt": "G"}
	fronts := map[string]MediaEvent{
		"front:a": {At: 100, From: "REJECT", To: "node:f"},
		"front:b": {At: 103, From: "standard", To: "node:g"},
	}
	events := map[string]MediaEvent{"HQ_IP": {At: 101, From: "REJECT", To: "pool:a"}}
	row := func(id, chain, kind string, at int) string {
		return fmt.Sprintf(`{"id":%q,"start":"1970-01-01T00:01:%02dZ","chains":[%s],"metadata":{"type":%q,"network":"tcp","destinationIP":"1.1.1.1","destinationPort":"443"},"upload":9,"download":8}`, id, at-60, chain, kind)
	}
	const landed = `"X","First","HQGroup"`
	body := []byte(`{"connections":[` + strings.Join([]string{
		row("a", landed, "Inner", 102),
		row("b", landed, "HTTP", 108),
		row("c", landed, "HTTP", 105),
		row("d", `"F1","F"`, "HTTP", 104),
		row("e", `"Y-alt","Second"`, "Inner", 106),
		row("f", `"Y-alt","Second"`, "HTTP", 110),
		row("boundary", `"G1","G"`, "HTTP", 103),
		row("wrong variant", `"Y","Second"`, "HTTP", 104),
		strings.Replace(row("not DoH", landed, "Inner", 101), "1.1.1.1", "192.0.2.2", 1),
		strings.Replace(row("no response", landed, "HTTP", 103), ":8}", ":0}", 1),
	}, ",") + `]}`)
	for _, tc := range []string{"verified", "pin", "limited"} {
		h := map[string]any{
			"groups":       map[string]string{"a": "First", "b": "Second"},
			"paths":        map[string]string{"front:a": "node:f", "front:b": "node:g"},
			"media":        map[string][]string{"HQ_IP": {"pool:a"}},
			"front_checks": fronts,
		}
		if tc == "pin" {
			h["pins"] = map[string]string{"front:b": "fixed"}
		}
		reads := 0
		traffic := RecoveryTraffic(&idx, events, h, 111, func() []byte {
			reads++
			if tc == "limited" {
				return nil
			}
			return body
		}, nil)
		after, _ := h["observed_after"].(map[string]observedAfter)
		if reads != 1 || after["front:b"] != (observedAfter{}) || traffic["front:b"] != "" {
			t.Fatal("no extra reads or inferred dialer", tc, reads, traffic, after)
		}
		if tc == "limited" {
			if len(after) > 0 || len(traffic) > 0 {
				t.Fatal("no evidence under memory protection")
			}
			continue
		}
		if after["front:a"] != (observedAfter{TCP: 4}) || after["landing:front:a"] != (observedAfter{DNS: 2, TCP: 5}) || after["HQ_IP"] != (observedAfter{DNS: 1, TCP: 4}) {
			t.Fatal(tc, after)
		}
		if (after["landing:front:b"] == (observedAfter{DNS: 3, TCP: 7})) != (tc == "verified") {
			t.Fatal(tc, after)
		}
	}
}
