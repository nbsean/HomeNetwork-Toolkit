// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestReadExitRows(t *testing.T) {
	const statusJSON = `{"BackendState":"Running","Self":{"Online":true,"ID":"router"},"Peer":{"android-key":{"Online":true,"TailscaleIPs":["100.75.2.8","fd7a:115c:a1e0::4"]}}}`
	var st status
	json.Unmarshal([]byte(statusJSON), &st)
	free := "24576"
	reads := 0
	var sample []byte
	h := host{file: func(path string) string {
		if path == "/proc/meminfo" {
			return "MemAvailable: " + free + " kB"
		}
		return "boot"
	},
		run: func(a ...string) (string, bool) {
			switch strings.Join(a, " ") {
			case "tailscale status --json":
				return statusJSON, true
			case "uci -q get openclash.config.cn_port":
				return "9090", true
			case "uci -q get openclash.config.dashboard_password":
				return "unit-secret", true
			}
			t.Fatal("unexpected action", a)
			return "", false
		},
		connections: func(p, k string) []byte { reads++; return sample }}
	q := request{"exits", clients(st, "boot")[0].Token, false}
	if _, err := h.exits(q); err == "" {
		t.Fatal("no consent")
	}
	q.Confirm = true
	free = "24575"
	if v, _ := h.exits(q); v.Exits.State != "memory" {
		t.Fatal(v)
	}
	free = "24576"
	expired := q
	expired.Revision = strings.Repeat("x", 24)
	if _, err := h.exits(expired); err != "stale view" || reads != 0 {
		t.Fatal("stale")
	}
	fixture := `{"metadata":{"type":"Tun","network":"tcp","sourceIP":"100.75.2.8","destinationIP":"198.18.0.3","host":"private.example","dnsMode":"fake-ip"},"id":"private-key","chains":["JP 01","Smart","日常默认"],"start":"2026-01-01T10:00:00Z","upload":24,"download":1}`
	b := strings.NewReplacer("100.75.2.8", "fd7a:115c:a1e0::4", "JP 01", "SEA 02", "private.example", "", "198.18.0.3", "203.0.113.1", "10:00", "10:01").Replace(fixture)
	sample = []byte(`{"connections":[` + strings.Join([]string{fixture, b, fixture, strings.Replace(fixture, "100.75.2.8", "100.75.2.9", 1), strings.ReplaceAll(b, "SEA 02", "https://key@example.org")}, ",") + "]}")
	v, e := h.exits(q)
	if e != "" || reads != exitReads || v.Exits.State != "ok" || len(v.Exits.Rows) != 3 || v.Exits.Rows[0].Node != "SEA 02" || v.Exits.Rows[0].Mode != "address" || v.Exits.Rows[2].Mode != "fake" {
		t.Fatal(e, v.Exits)
	}
	raw, _ := json.Marshal(v)
	for _, k := range []string{"100.75", "fd7a", "private", "https", "key@", "203.0", "198.18", "unit-secret"} {
		if strings.Contains(string(raw), k) {
			t.Fatal("leak", k)
		}
	}
	for _, raw := range []string{`{"connections":null}`, `{"connections":[]}`} {
		sample = []byte(raw)
		if x, _ := h.exits(q); x.Exits.State != "empty" {
			t.Fatal(x)
		}
	}
	for _, v := range []string{`{}`, `{"connections":"invalid"}`, strings.Repeat(" ", 524289), "{broken"} {
		sample = []byte(v)
		if x, _ := h.exits(q); x.Exits.State != "incomplete" {
			t.Fatal(x)
		}
	}
}
func TestExitEvidence(t *testing.T) {
	p := client{addr: "100.76.1.1", v6: netip.MustParseAddr("fd7a:115c:a1e0::7")}
	c := connection{Chains: []string{"DIRECT"}, Upload: 1, Download: 1}
	c.Metadata.SourceIP = p.addr
	c.Metadata.Network = "udp"
	c.Metadata.Type = "TProxy"
	c.Metadata.DestinationIP = "203.0.113.1"
	at := time.Now().UnixMilli()
	if x, ok := c.exitFor(p, at); !ok || x.Node != "DIRECT" || x.Mode != "address" || x.Opened != 0 {
		t.Fatal(x)
	}
	c.Metadata.SniffHost = "example.org"
	if x, _ := c.exitFor(p, at); x.Mode != "sniff" {
		t.Fatal(x)
	}
	for _, name := range []string{"secret", "https://private.example", "10.0.0.1:8443", "user@host", "x\\n<svg>", "ABCDEF0123456789ABCDEF0123456789"} {
		if displayLabel(name) != "" {
			t.Fatal(name)
		}
	}
	c.Metadata.SniffHost = ""
	for _, x := range []string{"127.0.0.1", "198.18.1.2", "192.168.1.1", "fd7a:115c:a1e0::7", "100.90.1.2"} {
		c.Metadata.DestinationIP = x
		if _, ok := c.exitFor(p, at); ok {
			t.Fatal(x)
		}
	}
	c.Metadata.DestinationIP = "203.0.113.1"
	c.Download = 0
	if _, ok := c.exitFor(p, at); ok {
		t.Fatal("one-way connection")
	}
}

func burstConn(node string, opened int64) connection {
	c := connection{Chains: []string{node, "Smart"}, Upload: 8, Download: 12, Start: time.UnixMilli(opened).UTC().Format(time.RFC3339Nano)}
	c.Metadata.Network = "tcp"
	c.Metadata.Type = "Tun"
	c.Metadata.Host = "sample.example"
	c.Metadata.DNSMode = "fake-ip"
	c.Metadata.SourceIP = "100.77.2.3"
	return c
}
func TestExitBurst(t *testing.T) {
	p := client{addr: "100.77.2.3"}
	series := [][]connection{{burstConn("old", 1)}, {burstConn("old", 1), burstConn("brief", 4)}, {burstConn("old", 1)}, nil, {burstConn("old", 9)}}
	calls, sleeps := 0, 0
	x := sampleExits(p, func() ([]connection, string) { calls++; return series[calls-1], "" }, func(d time.Duration) {
		if d != 300*time.Millisecond {
			t.Fatal(d)
		}
		sleeps++
	})
	if calls != 5 || sleeps != 4 || x.Partial || x.Truncated || len(x.Rows) != 2 || x.Rows[0].Opened != 9 || x.Rows[0].Seen != 23 || x.Rows[1].Seen != 2 || x.Rows[1].Node != "brief" {
		t.Fatal(calls, sleeps, x)
	}
	for _, why := range []string{"incomplete", "controller_unavailable", "skipped"} {
		calls = 0
		out := sampleExits(p, func() ([]connection, string) {
			calls++
			if calls == 1 {
				return series[0], ""
			}
			return nil, why
		}, func(time.Duration) {})
		if calls != 2 {
			t.Fatal(calls)
		}
		if why == "skipped" {
			if out.State != "memory" || len(out.Rows) > 0 {
				t.Fatal(out)
			}
		} else if !out.Partial || out.Samples != 1 || out.State != "ok" || len(out.Rows) != 1 {
			t.Fatal(out)
		}
	}
}
func TestExitLimitAndDistinctGroups(t *testing.T) {
	p := client{addr: "100.77.2.3"}
	var s exitSample
	rows := []connection{}
	for i := 1; i <= 7; i++ {
		rows = append(rows, burstConn(string(rune('A'+i)), int64(i)))
	}
	s.merge(p, rows, 100)
	if len(s.Rows) != 7 || s.Truncated || s.Rows[6].Opened != 1 {
		t.Fatal(s)
	}
	x := burstConn("B", 8)
	x.Chains[1] = "Second"
	s.merge(p, []connection{x, x}, 100)
	if len(s.Rows) != 8 || s.Rows[0].Group != "Second" {
		t.Fatal(s)
	}
	for i := 9; i <= 32; i++ {
		rows = append(rows, burstConn(string(rune('A'+i)), int64(i)))
	}
	s.merge(p, rows, 100)
	if !s.Truncated || len(s.Rows) != exitLimit || s.Rows[0].Opened != 32 || s.Rows[exitLimit-1].Opened != 9 {
		t.Fatal(s)
	}
}
