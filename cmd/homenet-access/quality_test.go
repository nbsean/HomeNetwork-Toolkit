// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestQualitySignals(t *testing.T) {
	one := uint64(1)
	retry := 352
	for _, tt := range []struct {
		want string
		set  func(*quality)
	}{
		{"ok", func(q *quality) {}},
		{"changed", func(q *quality) { q.Changed = true }},
		{"cold", func(q *quality) { q.Tunnel = []int{-1, 352}; q.NewRelay = true }},
		{"link", func(q *quality) { q.Tunnel = []int{900, 730}; q.NewRelay = true }},
		{"link", func(q *quality) { q.Tunnel = []int{-1, 990}; q.Discovery = -1 }},
		{"relay_signal", func(q *quality) { q.RelayErrors = &one; q.Tunnel = []int{800, -1} }},
		{"tunnel", func(q *quality) { q.Tunnel = []int{-1, -1} }},
		{"resumed", func(q *quality) { q.Tunnel = []int{-1, -1}; q.Retry = &retry }},
		{"stalled", func(q *quality) { q.Tunnel = []int{-1, -1}; q.Discovery = -1; q.SendOnly = true; q.After = "relay" }},
		{"link", func(q *quality) { q.Tunnel = []int{-1, -2} }},
		{"dns_signal", func(q *quality) { q.DNSErrors = &one }},
		{"dns", func(q *quality) { q.DNS = "failed" }},
		{"core", func(q *quality) { q.Core = "failed" }},
		{"overseas", func(q *quality) { q.Remote = "tls" }},
		{"local", func(q *quality) { q.Local = "connect" }},
		{"unknown", func(q *quality) { q.Tunnel = []int{-2, -2} }},
	} {
		q := quality{Path: "relay", Tunnel: []int{65, 78}, Core: "ok", DNS: "ok", Local: "ok", Remote: "ok", Discovery: 38}
		tt.set(&q)
		if got := q.classify(); got != tt.want {
			t.Fatal(tt.want, got)
		}
	}
	if delta(counters{"x": 5}, counters{"x": 0}, "x") != nil || delta(nil, nil, "missing") != nil {
		t.Fatal("reset treated as zero")
	}
	if pingResult("pong from private via DERP(test) in 1.067s", true) != 1067 || pingResult("timed out", false) != -1 || pingResult("unknown command", false) != -2 {
		t.Fatal("ping results")
	}
}

func TestQualityLocalOnly(t *testing.T) {
	f := fixture{live: true, armed: true, approved: true, advertised: true}
	h := f.host(t)
	base := h.run
	boot := "test-boot"
	free := "30000"
	h.file = func(p string) string {
		switch p {
		case "/proc/meminfo":
			return "MemAvailable: " + free + " kB"
		case "/proc/sys/kernel/random/boot_id":
			return boot
		}
		return "1"
	}
	h.connections = func(port, secret string) []byte {
		if port != "9090" || secret != "private-secret" {
			t.Fatal("controller")
		}
		return []byte(`{"connections":[{"metadata":{"network":"tcp","destinationIP":"192.0.2.1","destinationPort":"443"},"chains":["private-node"],"upload":300,"download":444}]}`)
	}
	pings := 0
	metrics := 0
	web := 0
	h.run = func(a ...string) (string, bool) {
		switch strings.Join(a, " ") {
		case "tailscale status --json":
			return `{"BackendState":"Running","TailscaleIPs":["100.75.2.7"],"Self":{"Online":true,"ID":"private-id","Relay":"test-a","ExitNodeOption":true},"Peer":{"private-key":{"OS":"android","Relay":"test-b","Online":true,"Active":true,"TailscaleIPs":["100.77.2.3"]},"other":{"Online":true,"TailscaleIPs":["192.0.2.1"]}}}`, true
		case "tailscale debug metrics":
			metrics++
			if metrics == 1 {
				return "dns_exit_node_query 10", true
			}
			return "dns_exit_node_query 13", true
		case "tailscale debug derp-map":
			return `{"Regions":{"2":{"RegionCode":"test-b","Nodes":[{"IPv4":"192.0.2.1"}]}}}`, true
		case "uci -q get openclash.config.cn_port":
			return "9090", true
		case "uci -q get openclash.config.dashboard_password":
			return "private-secret", true
		case "tailscale ping --tsmp --c=1 --timeout=2s 100.77.2.3":
			pings++
			return "pong from private via private in 55ms", true
		case "tailscale ping --until-direct=false --c=1 --timeout=2s 100.77.2.3":
			if pings != 2 {
				t.Fatal("discovery disturbed initial sample")
			}
			return "pong from private via DERP(test-b) in 66ms", true
		case bootService + " routing_ready", bootService + " dns_ready":
			return "", true
		}
		if a[0] == "curl" && (a[len(a)-1] == "https://www.baidu.com/favicon.ico" || a[len(a)-1] == "https://www.youtube.com/robots.txt") {
			web++
			return "200 0", true
		}
		return base(a...)
	}
	v := h.snapshot()
	if len(v.Clients) != 1 || pings+metrics+web != 0 {
		t.Fatal("passive status")
	}
	req := request{"diagnose", v.Clients[0].Token, false}
	if _, e := h.handle(req, ""); e == "" {
		t.Fatal("missing consent")
	}
	req.Confirm = true
	boot = "other"
	if _, e := h.handle(req, ""); e != "stale view" || pings != 0 {
		t.Fatal("stale token")
	}
	boot = "test-boot"
	free = "24575"
	if v, _ := h.handle(req, ""); v.Quality.Verdict != "memory" || pings+web+metrics != 0 {
		t.Fatal("low memory")
	}
	free = "30000"
	v, e := h.handle(req, "")
	q := v.Quality
	if e != "" || f.writes != 0 || web != 2 || q.Verdict != "ok" || q.SameRegion == nil || *q.SameRegion || q.RelayRoute != "proxy" || *q.DNSQueries != 3 || q.DNSErrors != nil {
		t.Fatal(e, q)
	}
	raw, _ := json.Marshal(v)
	for _, s := range []string{"private", "100.77", "100.75", "192.0.2", "test-a", "test-b", "test-boot"} {
		if strings.Contains(string(raw), s) {
			t.Fatal("unredacted")
		}
	}
	normal := h.run
	for _, want := range []string{"resumed", "tunnel", "stalled", "cold"} {
		steps, samples := 0, 0
		h.run = func(a ...string) (string, bool) {
			switch strings.Join(a, " ") {
			case "tailscale debug metrics":
				samples++
				if samples == 1 {
					return "magicsock_num_derp_conns 1\nmagicsock_send_data_derp 4\nmagicsock_recv_data_derp 2", true
				}
				if want == "cold" {
					return "magicsock_num_derp_conns 2\nmagicsock_send_data_derp 6\nmagicsock_recv_data_derp 3", true
				}
				return "magicsock_num_derp_conns 1\nmagicsock_send_data_derp 6\nmagicsock_recv_data_derp 2", true
			case "tailscale ping --tsmp --c=1 --timeout=2s 100.77.2.3":
				steps++
				if want == "cold" && steps == 2 || want == "resumed" && steps == 3 {
					return "pong from private in 340ms", true
				}
				return "timeout", false
			case "tailscale ping --until-direct=false --c=1 --timeout=2s 100.77.2.3":
				if steps != 2 || samples != 2 {
					t.Fatal("measured relay data too late")
				}
				if want == "stalled" {
					return "timeout", false
				}
				return "pong from private via DERP(test) in 340ms", true
			}
			return normal(a...)
		}
		res, err := h.handle(req, "")
		if err != "" || res.Quality.Verdict != want || f.writes != 0 {
			t.Fatal(want, err, res.Quality)
		}
		recheck := want == "resumed" || want == "tunnel"
		if (res.Quality.Retry != nil) != recheck || (steps == 3) != recheck || samples != 3 {
			t.Fatal("unexpected retry", want)
		}
	}
}
