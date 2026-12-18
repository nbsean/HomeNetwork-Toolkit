// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"strings"
	"testing"
)

func TestPeerExitRequiresReturnTraffic(t *testing.T) {
	raw := `{"connections":[{"metadata":{"sourceIP":"10.9.0.2"},"chains":["sample"],"download":100},{"metadata":{"sourceIP":"10.9.0.3"},"chains":["DIRECT"],"download":0}]}`
	protocol := "Direct"
	fetch := func(path string) []byte {
		if path == "/proxies" {
			return []byte(`{"proxies":{"sample":{"type":"` + protocol + `"}}}` + "\n200")
		}
		return []byte(raw + "\n200")
	}
	exit, traffic := classifyExit(fetch, "10.9.0.2")
	other, idle := classifyExit(fetch, "10.9.0.3")
	if exit != "direct" || traffic != "return" || other != "idle" || idle != "idle" {
		t.Fatal("incorrect attribution")
	}
	protocol = "WireGuard"
	if exit, _ := classifyExit(fetch, "10.9.0.2"); exit != "proxy" {
		t.Fatal("policy exit")
	}
	protocol = ""
	if exit, traffic := classifyExit(fetch, "10.9.0.2"); exit != "unknown" || traffic != "return" {
		t.Fatal("unknown egress should not be inferred")
	}
}

func TestClientTrafficEvidence(t *testing.T) {
	const row = `{"metadata":{"sourceIP":"10.0.0.2"}`
	const up = row + `,"upload":12,"download":0,"chains":["DIRECT"]}`
	const down = row + `,"upload":0,"download":20,"chains":["DIRECT"]}`
	const both = row + `,"upload":10,"download":20,"chains":["node"]}`
	const nodes = `{"proxies":{"node":{"type":"WireGuard","history":[{"private":"redacted"}]}}}`
	for _, tc := range []struct {
		rows, proxies, exit, traffic string
	}{
		{"", "", "idle", "idle"},
		{up, "", "idle", "sent"},
		{up + "," + down, "", "direct", "return"},
		{up + "," + strings.Replace(both, "10.0.0.2", "10.0.0.3", 1), "", "idle", "sent"},
		{both + "," + both, nodes, "proxy", "bidirectional"},
		{both + "," + down, nodes, "mixed", "bidirectional"},
		{down + "," + both, "", "unknown", "bidirectional"},
		{both, `{"proxies":{"node":{"type":"Reject"}}}`, "unknown", "bidirectional"},
		{row + `,"download":5}`, "", "unknown", "return"},
	} {
		reads := 0
		fetch := func(path string) []byte {
			reads++
			if path == "/connections" && reads == 1 {
				return []byte(`{"connections":[` + tc.rows + "]}\n200")
			}
			if path == "/proxies" && reads == 2 && tc.proxies != "" {
				return []byte(tc.proxies + "\n200")
			}
			if path != "/proxies" || reads != 2 || tc.exit != "unknown" {
				t.Fatal("unexpected controller read")
			}
			return nil
		}
		exit, traffic := classifyExit(fetch, "10.0.0.2")
		if exit != tc.exit || traffic != tc.traffic {
			t.Errorf("got %q/%q, want %q/%q", exit, traffic, tc.exit, tc.traffic)
		}
	}
}

func TestUnavailableTrafficEvidence(t *testing.T) {
	for _, raw := range []string{
		"", "{}\n200", `{"connections":null}` + "\n200", `{"connections":[]}` + "\n503",
		strings.Repeat(" ", 2<<20) + `{"connections":[]}` + "\n200",
	} {
		exit, tx := classifyExit(func(string) []byte { return []byte(raw) }, "10.0.0.2")
		if exit != "unknown" || tx != "unknown" {
			t.Error("unreadable snapshot interpreted as idle")
		}
	}
}
