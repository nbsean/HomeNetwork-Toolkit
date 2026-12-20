// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Only an opaque, boot-scoped choice is accepted. Do not accept arbitrary
// destinations, command flags, URLs or free-form names from the UI.
type client struct {
	Token            string `json:"token"`
	Kind             string `json:"kind"`
	Path             string `json:"path"`
	Active           bool   `json:"active"`
	addr, home, self string
	v6               netip.Addr
	rx, tx           uint64
}

func clients(s status, boot string) []client {
	var list []client
	if s.Self == nil || boot == "" {
		return nil
	}
	for key, p := range s.Peer {
		if !p.Online || key == "" {
			continue
		}
		addr := ""
		var v6 netip.Addr
		for _, a := range p.TailscaleIPs {
			if ip, err := netip.ParseAddr(a); err == nil && netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
				addr = ip.String()
			} else if err == nil && netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(ip) {
				v6 = ip
			}
		}
		if addr == "" {
			continue
		}
		k := strings.ToLower(p.OS)
		switch k {
		case "android", "ios", "windows", "macos", "linux":
		default:
			k = "other"
		}
		path := "unknown"
		if p.Active {
			if _, err := netip.ParseAddrPort(p.CurAddr); err == nil && p.PeerRelay == "" {
				path = "direct"
			} else if p.PeerRelay != "" {
				path = "peer"
			} else if p.Relay != "" {
				path = "relay"
			}
		}
		digest := sha256.Sum256([]byte(boot + "\x00" + s.Self.ID + "\x00" + key + "\x00" + addr))
		list = append(list, client{Token: fmt.Sprintf("%x", digest[:12]), Kind: k, Path: path, Active: p.Active, addr: addr, v6: v6, home: p.Relay, self: s.Self.Relay, rx: p.RxBytes, tx: p.TxBytes})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Token < list[j].Token })
	return list
}

type quality struct {
	WebRetries  *int    `json:"web_retries,omitempty"`
	Incoming    *uint64 `json:"tunnel_in,omitempty"`
	Outgoing    *uint64 `json:"tunnel_out,omitempty"`
	InDrops     *uint64 `json:"in_drops,omitempty"`
	OutDrops    *uint64 `json:"out_drops,omitempty"`
	Verdict     string  `json:"verdict"`
	Path        string  `json:"path"`
	After       string  `json:"after,omitempty"`
	Tunnel      []int   `json:"tunnel_ms,omitempty"`
	Discovery   int     `json:"discovery_ms"`
	Via         string  `json:"via,omitempty"`
	DNS         string  `json:"dns,omitempty"`
	Core        string  `json:"core,omitempty"`
	Local       string  `json:"domestic,omitempty"`
	Remote      string  `json:"overseas,omitempty"`
	DNSQueries  *uint64 `json:"dns_queries,omitempty"`
	DNSErrors   *uint64 `json:"dns_errors,omitempty"`
	RelayErrors *uint64 `json:"relay_errors,omitempty"`
	DataPath    string  `json:"data_path,omitempty"`
	TwoWay      bool    `json:"two_way,omitempty"`
	Changed     bool    `json:"changed,omitempty"`
	SameRegion  *bool   `json:"same_region,omitempty"`
	RelayRoute  string  `json:"relay_route,omitempty"`
	NewRelay    bool    `json:"new_relay,omitempty"`
	SendOnly    bool    `json:"relay_send_only,omitempty"`
	Retry       *int    `json:"retry_ms,omitempty"`
}

// Only match live TCP connections to known relay servers in either endpoint's
// home region. This is supporting evidence, not proof of which peer used it.
func (h host) relayRoute(p *client) string {
	if h.connections == nil || p.self == "" || p.home == "" {
		return ""
	}
	raw, ok := h.run("tailscale", "debug", "derp-map")
	var m struct {
		Regions map[string]struct {
			RegionCode string
			Nodes      []struct{ IPv4, IPv6, HostName string }
		}
	}
	if !ok || len(raw) > 524288 || json.Unmarshal([]byte(raw), &m) != nil {
		return "map_unavailable"
	}
	known := map[string]bool{}
	for _, r := range m.Regions {
		if r.RegionCode != p.home && r.RegionCode != p.self {
			continue
		}
		for _, n := range r.Nodes {
			known[n.IPv4] = true
			known[n.IPv6] = true
			known[n.HostName] = true
		}
	}
	delete(known, "")
	delete(known, "none")
	rows, why := h.liveConnections()
	if why != "" {
		return why
	}
	match := ""
	for _, r := range rows {
		x := r.Metadata
		if x.Network != "tcp" || x.DestinationPort != "443" || len(r.Chains) == 0 || r.Download == 0 || r.Upload == 0 || !(known[x.DestinationIP] || known[x.Host]) {
			continue
		}
		kind := "proxy"
		if r.Chains[0] == "DIRECT" {
			kind = "direct"
		}
		if match != "" && match != kind {
			return "mixed"
		}
		match = kind
	}
	if match == "" {
		return "unobserved"
	}
	return match
}

func (h host) memoryOK() bool {
	for _, line := range strings.Split(h.file("/proc/meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "MemAvailable:" && f[2] == "kB" {
			n, e := strconv.Atoi(f[1])
			return e == nil && n >= 24*1024
		}
	}
	return false
}

// Milliseconds, -1 for a proven timeout and -2 for unavailable. CLI output
// may contain sensitive endpoints, so never return any text from it.
func pingResult(raw string, ok bool) int {
	if !ok && (raw == "timeout" || strings.Contains(raw, "timed out") || strings.Contains(raw, "timeout waiting")) {
		return -1
	}
	for _, s := range strings.Split(raw, "\n") {
		i := strings.LastIndex(s, " in ")
		if !ok || !strings.HasPrefix(s, "pong from ") || i < 0 {
			continue
		}
		d, e := time.ParseDuration(strings.TrimSpace(s[i+4:]))
		if e == nil && d >= 0 && d <= time.Minute {
			return int((d + time.Millisecond - 1) / time.Millisecond)
		}
	}
	return -2
}

type counters map[string]uint64

func (h host) counters() counters {
	raw, ok := h.run("tailscale", "debug", "metrics")
	if !ok {
		return nil
	}
	c := counters{}
	for _, l := range strings.Split(raw, "\n") {
		f := strings.Fields(l)
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "tstun_in_from_wg", "tstun_out_to_wg", "tstun_in_from_wg_drop", "tstun_out_to_wg_drop", "dns_exit_node_query", "dns_exit_node_error_forward", "dns_exit_node_error_resolvconf", "dns_exit_node_error_name", "derp_client_recv_read_timeout", "magicsock_send_derp_dropped", "magicsock_send_derp_error", "magicsock_num_derp_conns", "magicsock_recv_data_derp", "magicsock_send_data_derp",
			"magicsock_recv_data_ipv4", "magicsock_recv_data_ipv6", "magicsock_send_data_ipv4", "magicsock_send_data_ipv6":
			if n, e := strconv.ParseUint(f[1], 10, 64); e == nil {
				c[f[0]] = n
			}
		}
	}
	return c
}
func delta(a, b counters, keys ...string) *uint64 {
	var sum uint64
	for _, k := range keys {
		old, ok := a[k]
		v, found := b[k]
		if !ok || !found || v < old {
			return nil
		}
		sum += v - old
	}
	return &sum
}

func (h host) web(url string) string {
	s, ok := h.run("curl", "-q", "-4", "--noproxy", "*", "--max-time", "4", "--connect-timeout", "3", "-s", "-o", "/dev/null", "-w", "%{http_code} %{exitcode}", url)
	f := strings.Fields(s)
	if len(f) != 2 {
		return "unknown"
	}
	code, _ := strconv.Atoi(f[0])
	if ok && code >= 200 && code < 400 {
		return "ok"
	}
	if code >= 400 && code <= 599 {
		return "http"
	}
	switch f[1] {
	case "6":
		return "dns"
	case "28":
		return "timeout"
	case "7":
		return "connect"
	case "35", "60":
		return "tls"
	}
	return "unknown"
}

func (q quality) classify() string {
	if q.Changed {
		return "changed"
	}
	lost, slow, known := 0, 0, 0
	for _, ms := range q.Tunnel {
		if ms == -1 {
			lost++
		}
		if ms >= 0 {
			known++
		}
		if ms >= 500 {
			slow++
		}
	}
	if q.WebRetries != nil && *q.WebRetries >= 2 && known > 0 && q.Core == "ok" && q.DNS == "ok" {
		return "handshake"
	}
	if q.Core == "failed" {
		return "core"
	}
	if q.DNS == "failed" || q.Local == "dns" || q.Remote == "dns" {
		return "dns"
	}
	if q.Local == "ok" && q.Remote == "ok" {
		if q.Path == "relay" && q.RelayErrors != nil && *q.RelayErrors > 0 && (lost > 0 || slow > 0) {
			return "relay_signal"
		}
		if lost == 2 && q.Discovery >= 0 {
			if q.Retry != nil && *q.Retry >= 0 {
				return "resumed"
			}
			return "tunnel"
		}
		if lost == 2 && q.SendOnly && q.Discovery == -1 && q.After == "relay" {
			return "stalled"
		}
		if q.NewRelay && len(q.Tunnel) == 2 && q.Tunnel[1] >= 0 && q.Tunnel[1] < 500 &&
			(q.Tunnel[0] == -1 || q.Tunnel[0] >= 500 && q.Tunnel[0] > 2*q.Tunnel[1]) {
			return "cold"
		}
		if lost > 0 || slow > 0 || q.Discovery >= 500 || q.Discovery == -1 {
			return "link"
		}
		if q.DNSErrors != nil && *q.DNSErrors > 0 {
			return "dns_signal"
		}
		if known == 2 && q.Discovery >= 0 && q.Core == "ok" && q.DNS == "ok" {
			return "ok"
		}
	}
	if q.Local == "ok" && q.Remote != "" && q.Remote != "unknown" && q.Remote != "ok" {
		return "overseas"
	}
	if q.Local != "unknown" && q.Local != "" && q.Local != "ok" {
		return "local"
	}
	return "unknown"
}

func (h host) diagnose(req request) (view, string) {
	if !req.Confirm || len(req.Revision) != 24 {
		return view{}, "invalid request"
	}
	q := &quality{Discovery: -2}
	v := view{Quality: q}
	limited := func() (view, string) { q.Verdict = "memory"; return v, "" }
	if !h.memoryOK() {
		return limited()
	}
	v = h.snapshot()
	v.Quality = q
	if v.State != "running" {
		q.Verdict = "offline"
		return v, ""
	}
	var target *client
	for i := range v.Clients {
		if v.Clients[i].Token == req.Revision {
			target = &v.Clients[i]
			break
		}
	}
	if target == nil {
		return view{}, "stale view"
	}
	q.Path = target.Path
	if !h.memoryOK() {
		return limited()
	}
	before := h.counters()
	// TSMP measures the existing tunnel before a discovery ping can wake
	// another path. Never run a group delay test or change the selected exit.
	tunnel := func() int {
		return pingResult(h.run("tailscale", "ping", "--tsmp", "--c=1", "--timeout=2s", target.addr))
	}
	for i := 0; i < 2; i++ {
		if !h.memoryOK() {
			return limited()
		}
		q.Tunnel = append(q.Tunnel, tunnel())
	}
	// Limit the observation window to the two tunnel probes. A later
	// discovery ping may open a new connection on its own.
	if (q.Tunnel[0] == -1 || q.Tunnel[0] >= 500) && h.memoryOK() {
		mid := h.counters()
		added := delta(before, mid, "magicsock_num_derp_conns")
		data := delta(before, mid, "magicsock_recv_data_derp")
		sent := delta(before, mid, "magicsock_send_data_derp")
		possibleRelay := target.Path == "relay" || target.Path == "unknown"
		q.NewRelay = possibleRelay && added != nil && *added > 0 && data != nil && *data > 0
		q.SendOnly = possibleRelay && sent != nil && *sent > 0 && data != nil && *data == 0
	}
	for _, test := range []struct {
		name string
		dst  *string
	}{{"routing_ready", &q.Core}, {"dns_ready", &q.DNS}} {
		if !h.memoryOK() {
			return limited()
		}
		*test.dst = "failed"
		if _, ok := h.run(bootService, test.name); ok {
			*test.dst = "ok"
		}
	}
	if q.Core == "ok" && q.DNS == "ok" {
		if !h.memoryOK() {
			return limited()
		}
		q.Local = h.web("https://www.baidu.com/favicon.ico")
		if !h.memoryOK() {
			return limited()
		}
		q.Remote = h.web("https://www.youtube.com/robots.txt")
	}
	if !h.memoryOK() {
		return limited()
	}
	// The default "until direct" returns exit code 1 for a successful
	// relayed pong. A single discovery response is sufficient here.
	r, ok := h.run("tailscale", "ping", "--until-direct=false", "--c=1", "--timeout=2s", target.addr)
	q.Discovery = pingResult(r, ok)
	if q.Discovery >= 0 {
		switch {
		case strings.Contains(r, " via DERP("):
			q.Via = "relay"
		case strings.Contains(r, " via peer-relay"):
			q.Via = "peer"
		case strings.Contains(r, " via "):
			q.Via = "direct"
		}
		// Discovery can wake a path without restoring encrypted traffic.
		// Recheck once only after two actual timeouts and a discovery pong.
		if q.Tunnel[0] == -1 && q.Tunnel[1] == -1 {
			if !h.memoryOK() {
				return limited()
			}
			retry := tunnel()
			q.Retry = &retry
		}
	}
	if !h.memoryOK() {
		return limited()
	}
	after := h.counters()
	q.DNSQueries = delta(before, after, "dns_exit_node_query")
	q.DNSErrors = delta(before, after, "dns_exit_node_error_forward", "dns_exit_node_error_resolvconf", "dns_exit_node_error_name")
	q.Incoming = delta(before, after, "tstun_in_from_wg")
	q.Outgoing = delta(before, after, "tstun_out_to_wg")
	q.InDrops = delta(before, after, "tstun_in_from_wg_drop")
	q.OutDrops = delta(before, after, "tstun_out_to_wg_drop")
	if h.flows != nil && h.memoryOK() {
		if rows := h.flows([]client{*target}); rows != nil {
			n := len(rows)
			q.WebRetries = &n
		}
	}
	q.RelayErrors = delta(before, after, "derp_client_recv_read_timeout", "magicsock_send_derp_dropped", "magicsock_send_derp_error")
	if !h.memoryOK() {
		return limited()
	}
	raw, ok := h.run("tailscale", "status", "--json")
	var s status
	if !ok || json.Unmarshal([]byte(raw), &s) != nil || s.BackendState != "Running" || s.Self == nil || !s.Self.Online {
		q.Verdict = "unknown"
		return v, ""
	}
	active := 0
	for _, peer := range s.Peer {
		if peer.Active && peer.Online {
			active++
		}
	}
	for _, p := range clients(s, h.file("/proc/sys/kernel/random/boot_id")) {
		if p.Token != target.Token {
			continue
		}
		q.After = p.Path
		q.DataPath = checkPath(before, after, *target, p, active == 1 && v.active == 1)
		q.TwoWay = p.rx > target.rx && p.tx > target.tx
		q.Changed = target.home != p.home || target.self != p.self || p.rx < target.rx || p.tx < target.tx ||
			target.Path != "unknown" && target.Path != p.Path || q.Via != "" && p.Path != "unknown" && q.Via != p.Path
		if p.Path != "relay" {
			q.NewRelay, q.SendOnly = false, false
		} else if p.self != "" && p.home != "" {
			// Idle peers have no reliable initial path. Match live relay
			// connections after sampling, when a cold path may have opened.
			same := p.self == p.home
			q.SameRegion = &same
			if h.memoryOK() {
				q.RelayRoute = h.relayRoute(&p)
			}
		}
		q.Verdict = q.classify()
		return v, ""
	}
	q.Verdict = "offline"
	return v, ""
}
