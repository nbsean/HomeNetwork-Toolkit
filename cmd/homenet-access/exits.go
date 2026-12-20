// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Read only on an explicit request. Do not put hosts, IPs, connection
// IDs, match payloads or a client's activity history in the RPC response.
type connection struct {
	Metadata         struct{ Network, Type, SourceIP, DestinationIP, DestinationPort, Host, SniffHost, DNSMode string }
	Chains           []string
	Start            string
	Upload, Download uint64
}
type exitRow struct {
	// Bits 0..4 indicate which successful reads saw this combination.
	Seen   uint8  `json:"seen"`
	Node   string `json:"node"`
	Group  string `json:"group,omitempty"`
	Mode   string `json:"mode"`
	Opened int64  `json:"opened,omitempty"`
}
type exitSample struct {
	Samples   int       `json:"samples"`
	Truncated bool      `json:"truncated,omitempty"`
	Partial   bool      `json:"partial,omitempty"`
	State     string    `json:"state"`
	At        int64     `json:"at,omitempty"`
	Rows      []exitRow `json:"rows,omitempty"`
}

// Some cores report explicit null when idle. Never confuse an omitted
// field or an incomplete response with an empty connection list.
type connectionList struct {
	present bool
	rows    []connection
}

func (l *connectionList) UnmarshalJSON(raw []byte) error {
	l.present = true
	return json.Unmarshal(raw, &l.rows)
}

// A new reader belongs to one request only. Never retain credentials
// across clicks or repeat UCI reads during the capture window.
type connectionReader func() ([]connection, string)

func (h host) liveConnections() ([]connection, string) {
	read, why := h.connectionReader()
	if why != "" {
		return nil, why
	}
	return read()
}

func (h host) connectionReader() (connectionReader, string) {
	if h.connections == nil {
		return nil, "controller_unavailable"
	}
	port, ok := h.run("uci", "-q", "get", "openclash.config.cn_port")
	if n, err := strconv.ParseUint(port, 10, 16); !ok || err != nil || n == 0 {
		return nil, "controller_unavailable"
	}
	key, ok := h.run("uci", "-q", "get", "openclash.config.dashboard_password")
	if !ok || strings.ContainsAny(key, "\r\n\x00") || !h.memoryOK() {
		return nil, "skipped"
	}
	return func() ([]connection, string) {
		if !h.memoryOK() {
			return nil, "skipped"
		}
		b := h.connections(port, key)
		if len(b) == 0 {
			return nil, "controller_unavailable"
		}
		var data struct{ Connections connectionList }
		if len(b) > 524288 || json.Unmarshal(b, &data) != nil || !data.Connections.present {
			return nil, "incomplete"
		}
		return data.Connections.rows, ""
	}, ""
}

// Node labels are shown only in the local admin panel. Suppress endpoint,
// URL, credential-like or control text, even when supplied as a label.
var privateLabel = regexp.MustCompile(`(?i)([[:cntrl:]<>@/\\?#=&]|[0-9]{1,3}(\.[0-9]{1,3}){3}|[a-f0-9]*:[a-f0-9]*:|[a-z0-9_-]{32}|[a-z0-9-]+\.[a-z]{2,}\b|password|passwd|token|secret|bearer)`)

func displayLabel(name string) string {
	name = strings.TrimSpace(name)
	if len(name) > 120 || privateLabel.MatchString(name) {
		return ""
	}
	return name
}
func (c connection) exitFor(p client, at int64) (exitRow, bool) {
	var row exitRow
	m := c.Metadata
	if (m.Type != "Tun" && m.Type != "TProxy" && m.Type != "Redir") || (m.Network != "tcp" && m.Network != "udp") ||
		c.Upload == 0 || c.Download == 0 || len(c.Chains) == 0 || len(c.Chains) > 32 {
		return row, false
	}
	src, e := netip.ParseAddr(m.SourceIP)
	if e != nil || (src.Unmap().String() != p.addr && (!p.v6.IsValid() || src != p.v6)) {
		return row, false
	}
	node := c.Chains[0]
	if node == "" || node == "PASS" || strings.HasPrefix(node, "REJECT") {
		return row, false
	}
	dest, err := netip.ParseAddr(m.DestinationIP)
	if err == nil && (!dest.IsGlobalUnicast() || dest.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(dest)) {
		return row, false
	}
	row.Node = displayLabel(node)
	if len(c.Chains) > 1 {
		row.Group = displayLabel(c.Chains[len(c.Chains)-1])
	}
	name := func(s string) bool { _, err := netip.ParseAddr(s); return s != "" && err != nil }
	switch {
	case name(m.Host) && strings.EqualFold(m.DNSMode, "fake-ip"):
		row.Mode = "fake"
	case name(m.Host):
		row.Mode = "domain"
	case name(m.SniffHost):
		row.Mode = "sniff"
	case err == nil && !netip.MustParsePrefix("198.18.0.0/15").Contains(dest):
		row.Mode = "address"
	default:
		return exitRow{}, false
	}
	if t, e := time.Parse(time.RFC3339Nano, c.Start); e == nil && t.UnixMilli() > 0 && t.UnixMilli() <= at {
		row.Opened = t.UnixMilli()
	}
	return row, true
}

const (
	exitLimit    = 24
	exitReads    = 5
	exitInterval = 300 * time.Millisecond
)

// Keep the newest observation for each node/group/mode. Combining
// snapshots must not make a completed flow look current.
func (s *exitSample) merge(p client, rows []connection, at int64) {
	bit := uint8(1 << s.Samples)
	s.Samples++
	s.At = at
	for i := range rows {
		x, ok := rows[i].exitFor(p, at)
		if !ok {
			continue
		}
		x.Seen = bit
		dup := -1
		for j, e := range s.Rows {
			if x.Node == e.Node && x.Group == e.Group && x.Mode == e.Mode {
				dup = j
				break
			}
		}
		if dup >= 0 {
			x.Seen |= s.Rows[dup].Seen
			if x.Opened <= s.Rows[dup].Opened {
				s.Rows[dup].Seen = x.Seen
				continue
			}
			s.Rows = append(s.Rows[:dup], s.Rows[dup+1:]...)
		}
		// Rows stay sorted, so a large response never creates an unbounded map.
		i := sort.Search(len(s.Rows), func(j int) bool { return s.Rows[j].Opened < x.Opened })
		if len(s.Rows) == exitLimit {
			s.Truncated = true
			if i == exitLimit {
				continue
			}
			s.Rows = s.Rows[:exitLimit-1]
		}
		s.Rows = append(s.Rows, exitRow{})
		copy(s.Rows[i+1:], s.Rows[i:])
		s.Rows[i] = x
	}
}

func sampleExits(p client, read connectionReader, sleep func(time.Duration)) *exitSample {
	s := &exitSample{State: "empty"}
	start := time.Now()
	for i := 0; i < exitReads; i++ {
		if i > 0 {
			// Do not fire catch-up requests when a controller is slow.
			if time.Since(start) > 1500*time.Millisecond {
				break
			}
			sleep(exitInterval)
			if time.Since(start) > 1800*time.Millisecond {
				break
			}
		}
		rows, why := read()
		if why != "" {
			if why == "skipped" {
				return &exitSample{State: "memory"}
			}
			if s.Samples == 0 {
				s.State = why
			}
			break
		}
		s.merge(p, rows, time.Now().UnixMilli())
	}
	s.Partial = s.Samples > 0 && s.Samples < exitReads
	if len(s.Rows) > 0 {
		s.State = "ok"
	}
	return s
}

func (h host) selectedClient(token string) (client, string) {
	raw, ok := h.run("tailscale", "status", "--json")
	var st status
	if !ok || len(raw) > 524288 || json.Unmarshal([]byte(raw), &st) != nil || st.BackendState != "Running" || st.Self == nil || !st.Self.Online || st.Self.ID == "" {
		return client{}, "offline"
	}
	for _, p := range clients(st, h.file("/proc/sys/kernel/random/boot_id")) {
		if p.Token == token {
			return p, ""
		}
	}
	return client{}, "stale view"
}

func (h host) exits(q request) (view, string) {
	if !q.Confirm || len(q.Revision) != 24 {
		return view{}, "invalid request"
	}
	result := &exitSample{State: "memory"}
	v := view{State: "unknown", Exits: result}
	if !h.memoryOK() {
		return v, ""
	}
	peer, err := h.selectedClient(q.Revision)
	if err == "stale view" {
		return view{}, err
	}
	if err != "" {
		result.State = err
		return v, ""
	}
	if !h.memoryOK() {
		return v, ""
	}
	read, why := h.connectionReader()
	if why == "skipped" {
		return v, ""
	}
	if why != "" {
		result.State = why
		return v, ""
	}
	sample := sampleExits(peer, read, time.Sleep)
	if sample.Samples > 0 {
		if !h.memoryOK() {
			return v, ""
		}
		after, err := h.selectedClient(q.Revision)
		if err == "offline" {
			result.State = err
			return v, ""
		}
		if err != "" || peer.addr != after.addr || peer.v6 != after.v6 {
			return view{}, "stale view"
		}
	}
	v.Exits = sample
	return v, ""
}
