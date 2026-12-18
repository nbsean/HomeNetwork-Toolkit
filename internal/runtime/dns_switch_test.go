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
