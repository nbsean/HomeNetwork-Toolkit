// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPendingRecovery(t *testing.T) {
	read := func(ip, st, tx, attempts string, inode int) stalled {
		s := stalled{}
		queued(strings.NewReader(fmt.Sprintf(" 1: 00000000:11AA %s:01BB %s %s:00000000 01:00000200 %s 0 0 %d", ip, st, tx, attempts, inode)), s)
		return s
	}
	for _, ip := range []string{"03024D64", "0000000000000000FFFF000003024D64", "5C117AFD0000E0A10000000003000000"} {
		start := read(ip, "01", "00000020", "00000001", 37)
		if len(start) != 1 {
			t.Fatal("valid signal", ip)
		}
		for _, end := range []stalled{
			start, read(ip, "01", "00000020", "00000002", 38), read(ip, "01", "00000000", "00000003", 37),
			read(ip, "02", "00000020", "00000002", 37), read("C0000201", "01", "00000020", "00000002", 37),
		} {
			if _, ok := start.grew(end); ok {
				t.Fatal("invalid trigger")
			}
		}
		if _, ok := start.grew(read(ip, "01", "00000020", "00000002", 37)); !ok {
			t.Fatal("lost trigger")
		}
	}
}

func TestRecoveryBackoff(t *testing.T) {
	key := pending{inode: 37}
	for _, tc := range []struct {
		name                                      string
		increase, disappear, memoryDrop, wantTime int
		want                                      uint64
	}{
		{"normal", 3, 99, 99, 6, 3},
		{"proxy retry just after first check", 7, 99, 99, 7, 3},
		{"late retry", 12, 99, 99, 12, 3},
		{"ack before next retry", 9, 8, 99, 8, 0},
		{"memory low while waiting", 10, 99, 8, 8, 0},
		{"no increase", 99, 99, 99, 18, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			elapsed := 0
			h := host{file: func(string) string {
				if elapsed >= tc.memoryDrop {
					return "MemAvailable: 24575 kB"
				}
				return "MemAvailable: 24576 kB"
			}}
			read := func() stalled {
				if elapsed == tc.disappear {
					return stalled{}
				}
				if elapsed >= tc.increase {
					return stalled{key: 3}
				}
				return stalled{key: 2}
			}
			_, got := h.confirmLoss(read, func(d time.Duration) { elapsed += int(d / time.Second) })
			if got != tc.want || elapsed != tc.wantTime {
				t.Fatal(got, elapsed)
			}
		})
	}
}

func TestRecoveryOnlyOnEvidence(t *testing.T) {
	for _, tt := range []struct {
		mode, want           string
		pings, disco, redial int
	}{
		{"ok", "answered", 1, 0, 0}, {"wakes", "resumed", 2, 1, 0}, {"fail", "unconfirmed", 3, 1, 1}, {"cold", "reconnected", 3, 1, 1},
		{"multi", "unconfirmed", 2, 1, 0}, {"relayCount", "unconfirmed", 2, 1, 0}, {"traffic", "unconfirmed", 2, 1, 0},
		{"changed", "unconfirmed", 2, 1, 0}, {"noMetric", "unconfirmed", 2, 1, 0}, {"unsupported", "unconfirmed", 1, 0, 0},
		{"idle", "", 0, 0, 0}, {"memory", "", 0, 0, 0}, {"stopped", "", 0, 0, 0}, {"cleared", "", 0, 0, 0}, {"probeOK", "unconfirmed", 2, 1, 0}, {"forwarded", "unconfirmed", 2, 1, 0},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			f := fixture{armed: true, approved: true, advertised: true, live: true}
			h := f.host(t)
			base := h.run
			h.file = func(path string) string {
				if path == "/proc/meminfo" {
					if tt.mode == "memory" {
						return "MemAvailable: 24575 kB"
					}
					return "MemAvailable: 29000 kB"
				}
				return "1"
			}
			pings, disco, redial, metrics, reads := 0, 0, 0, 0, 0
			h.run = func(a ...string) (string, bool) {
				switch strings.Join(a, " ") {
				case "tailscale status --json":
					reads++
					extra := ""
					if tt.mode == "multi" {
						extra = `,"b":{"Active":true,"Online":true,"Relay":"test"}`
					}
					addr := "100.77.2.3"
					if tt.mode == "changed" && reads > 1 {
						addr = "100.77.2.4"
					}
					return fmt.Sprintf(`{"BackendState":"Running","TailscaleIPs":["100.75.2.7"],"Self":{"ID":"private-id","Online":true,"ExitNodeOption":%t,"Relay":"test"},"Peer":{"a":{"Active":%t,"Online":true,"Relay":"test","TailscaleIPs":["%s"]}%s}}`, tt.mode != "stopped", tt.mode != "idle", addr, extra), true
				case "tailscale debug metrics":
					metrics++
					received, links := 3, 1
					if tt.mode == "relayCount" {
						links = 2
					}
					if tt.mode == "traffic" {
						received += metrics
					}
					if tt.mode == "noMetric" {
						return "", false
					}
					return fmt.Sprintf("magicsock_num_derp_conns %d\nmagicsock_recv_data_derp %d\nmagicsock_send_data_derp %d", links, received, metrics), true
				case "tailscale ping --tsmp --c=1 --timeout=2s 100.77.2.3":
					pings++
					if tt.mode == "ok" || tt.mode == "wakes" && pings == 2 || tt.mode == "cold" && pings == 3 {
						return "pong from mobile in 213ms", true
					}
					if tt.mode == "unsupported" {
						return "", false
					}
					return "timeout", false
				case "tailscale ping --until-direct=false --c=1 --timeout=2s 100.77.2.3":
					disco++
					if tt.mode == "probeOK" {
						return "pong from peer in 11ms", true
					}
					return "timeout", false
				case "tailscale debug break-derp-conns":
					redial++
					return "", true
				}
				return base(a...)
			}
			h.forwardOnly = tt.mode == "forwarded"
			got := h.repair(pending{peer: netip.MustParseAddr("100.77.2.3")}, func() bool { return tt.mode != "cleared" }, func(time.Duration) {}, &event{})
			if got != tt.want || pings != tt.pings || disco != tt.disco || redial != tt.redial || f.writes != 0 {
				t.Fatal(got, pings, disco, redial, f.writes)
			}
		})
	}
}
