// SPDX-License-Identifier: GPL-3.0-or-later
package main

import "testing"

func TestPeerExitRequiresReturnTraffic(t *testing.T) {
	raw := `{"connections":[{"metadata":{"sourceIP":"10.9.0.2"},"chains":["sample"],"download":100},{"metadata":{"sourceIP":"10.9.0.3"},"chains":["DIRECT"],"download":0}]}`
	protocol := "Direct"
	fetch := func(path string) string {
		if path == "/proxies" {
			return `{"proxies":{"sample":{"type":"` + protocol + `"}}}` + "\n200"
		}
		return raw + "\n200"
	}

	if classifyExit(fetch, "10.9.0.2") != "direct" || classifyExit(fetch, "10.9.0.3") != "idle" {
		t.Fatal("incorrect attribution")
	}
	protocol = "WireGuard"
	if classifyExit(fetch, "10.9.0.2") != "proxy" {
		t.Fatal("policy exit")
	}
	protocol = ""
	if classifyExit(fetch, "10.9.0.2") != "unknown" {
		t.Fatal("unknown egress should not be inferred")
	}
}
