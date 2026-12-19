// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

const accessRAM = "/var/run/homenet-access"

// A candidate is an established TCP connection terminating on the router
// (including a transparent proxy socket), with unacknowledged outbound data.
// Neither the global TCP counter nor a silent client proves a broken tunnel.
type pending struct {
	peer          netip.Addr
	inode         uint64
	local, remote string
}

type stalled map[pending]uint64

func queued(r io.Reader, dst stalled) {
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	for len(dst) < 32 && sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != "01" {
			continue
		}
		queue, _, found := strings.Cut(f[4], ":")
		n, e := strconv.ParseUint(queue, 16, 32)
		if !found || e != nil || n == 0 {
			continue
		}
		retries, e := strconv.ParseUint(f[6], 16, 32)
		if e != nil || retries == 0 {
			continue
		}
		inode, e := strconv.ParseUint(f[9], 10, 64)
		if e != nil || inode == 0 {
			continue
		}
		ip, port, ok := strings.Cut(f[2], ":")
		if !ok || len(port) != 4 || len(ip) != 8 && len(ip) != 32 {
			continue
		}
		raw, e := hex.DecodeString(ip)
		if e != nil {
			continue
		}
		for i := 0; i < len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		addr, _ := netip.AddrFromSlice(raw)
		addr = addr.Unmap()
		if !netip.MustParsePrefix("100.64.0.0/10").Contains(addr) && !netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(addr) {
			continue
		}
		dst[pending{addr, inode, f[1], f[2]}] = retries
	}
}

func pendingNow() stalled {
	s := stalled{}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if f, err := os.Open(path); err == nil {
			queued(f, s)
			f.Close()
		}
	}
	return s
}

func (s stalled) grew(next stalled) (pending, bool) {
	var best pending
	for k, n := range s {
		if next[k] > n && (best.inode == 0 || k.inode < best.inode) {
			best = k
		}
	}
	return best, best.inode != 0
}

// TCP retransmission backoff can put the next retry just outside the first
// six seconds. Retain only the same continuously pending sockets. Waiting
// neither locks out administration nor sends packets.
func (h host) confirmLoss(read func() stalled, pause func(time.Duration)) (pending, uint64) {
	first := read()
	for delay, elapsed := 6, 0; len(first) != 0 && elapsed < 18; delay = 1 {
		pause(time.Duration(delay) * time.Second)
		elapsed += delay
		if !h.memoryOK() {
			break
		}
		next := read()
		if k, ok := first.grew(next); ok {
			return k, next[k]
		}
		for k, n := range first {
			if next[k] != n {
				delete(first, k)
			}
		}
	}
	return pending{}, 0
}

func (h host) eligible(addr netip.Addr) (client, bool) {
	if !h.memoryOK() {
		return client{}, false
	}
	v := h.snapshot()
	if v.State != "running" || !v.Advertised || !v.Approved || v.Reason != "" || v.Guard != "armed" {
		return client{}, false
	}
	for _, p := range v.Clients {
		if p.Active && (p.addr == addr.String() || p.v6 == addr) && p.Path != "unknown" {
			return p, v.active == 1
		}
	}
	return client{}, false
}

// A discovery request can wake a path. Reserve the daemon-wide reconnect
// for a single silent relay with one active client and two TSMP timeouts.
// Never move a service group, change a route or restart tailscaled.
func (h host) repair(k pending, still func() bool, pause func(time.Duration), report *event) string {
	p, alone := h.eligible(k.peer)
	if p.addr == "" || !h.memoryOK() {
		return ""
	}
	report.Before = p.Path
	report.Action = "check"
	before := h.counters()
	probe := func() int {
		if !h.memoryOK() {
			return -2
		}
		return pingResult(h.run("tailscale", "ping", "--tsmp", "--c=1", "--timeout=2s", p.addr))
	}
	if !still() || !h.memoryOK() {
		return ""
	}
	switch probe() {
	case -2:
		return "unconfirmed"
	case -1:
	default:
		return "answered"
	}
	if !still() || !h.memoryOK() {
		return "unconfirmed"
	}
	report.Action = "discover"
	discovery := pingResult(h.run("tailscale", "ping", "--until-direct=false", "--c=1", "--timeout=2s", p.addr))
	if r := probe(); r >= 0 {
		return "resumed"
	} else if r != -1 {
		return "unconfirmed"
	}
	if h.forwardOnly || !alone || p.Path != "relay" || discovery != -1 || before["magicsock_num_derp_conns"] != 1 || !h.memoryOK() {
		return "unconfirmed"
	}
	now, only := h.eligible(k.peer)
	if !only || now.Token != p.Token || now.Path != "relay" || now.home != p.home || now.self != p.self || now.rx != p.rx || !h.memoryOK() {
		return "unconfirmed"
	}
	after := h.counters()
	sent := delta(before, after, "magicsock_send_data_derp")
	got := delta(before, after, "magicsock_recv_data_derp")
	if sent == nil || *sent == 0 || got == nil || *got != 0 || after["magicsock_num_derp_conns"] != 1 || !still() || !h.memoryOK() {
		return "unconfirmed"
	}
	report.Action = "rebuild"
	if _, ok := h.run("tailscale", "debug", "break-derp-conns"); !ok {
		return "unconfirmed"
	}
	pause(2 * time.Second)
	if probe() >= 0 {
		return "reconnected"
	}
	return "unconfirmed"
}

func recoveryResult(s string) string {
	switch s {
	case "handshake", "answered", "resumed", "reconnected", "unconfirmed":
		return s
	}
	return ""
}

// Count forwarded SYN-ACK retransmits separately from local TCP sockets.
// Only retain tuples for the selected peers in RAM. Truncated tables,
// missing accounting and silent connections do not authorize any probe.
func handshakeRows(r io.Reader, peers []client) stalled {
	allow := map[netip.Addr]bool{}
	for _, p := range peers {
		if a, e := netip.ParseAddr(p.addr); e == nil {
			allow[a] = true
		}
		if p.v6.IsValid() {
			allow[p.v6] = true
		}
	}
	limit := &io.LimitedReader{R: r, N: 512 << 10}
	scan := bufio.NewScanner(limit)
	scan.Buffer(make([]byte, 4096), 8192)
	out := stalled{}
	for scan.Scan() {
		b := scan.Bytes()
		if !bytes.Contains(b, []byte(" SYN_RECV ")) {
			continue
		}
		f := strings.Fields(string(b))
		if len(f) < 16 || f[2] != "tcp" || f[5] != "SYN_RECV" || (f[9] != "dport=443" && f[9] != "dport=80") {
			continue
		}
		a, e := netip.ParseAddr(strings.TrimPrefix(f[6], "src="))
		if e != nil || !allow[a] {
			continue
		}
		d, e := netip.ParseAddr(strings.TrimPrefix(f[7], "dst="))
		if e != nil || !d.IsGlobalUnicast() || d.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(d.Unmap()) {
			continue
		}
		sp, e := strconv.ParseUint(strings.TrimPrefix(f[8], "sport="), 10, 16)
		if e != nil || sp == 0 {
			continue
		}
		var n uint64
		blocks := 0
		for _, v := range f[10:] {
			if strings.HasPrefix(v, "packets=") {
				blocks++
				if blocks == 2 {
					n, _ = strconv.ParseUint(v[8:], 10, 64)
				}
			}
		}
		if blocks != 2 {
			return nil
		}
		if n < 2 {
			continue
		}
		out[pending{a, sp, d.String(), f[9]}] = n
		if len(out) > 64 {
			return nil
		}
	}
	if scan.Err() != nil || limit.N <= 0 {
		return nil
	}
	return out
}

func handshakes(peers []client) stalled {
	// Without per-direction packet accounting, zero is not a measurement.
	// Never enable accounting on behalf of the user.
	b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_acct")
	if err != nil || !bytes.Equal(bytes.TrimSpace(b), []byte("1")) {
		return nil
	}
	f, err := os.Open("/proc/net/nf_conntrack")
	if err != nil {
		return nil
	}
	defer f.Close()
	return handshakeRows(f, peers)
}

func repeated(first, next stalled) (pending, bool) {
	seen := map[netip.Addr]uint64{}
	for k, n := range first {
		if next != nil && next[k] <= n {
			continue
		}
		if prev := seen[k.peer]; prev != 0 && prev != k.inode {
			return k, true
		}
		seen[k.peer] = k.inode
	}
	return pending{}, false
}

// Reuse the traffic-triggered mobile inspection. No new timer, no probe
// on idle, and no daemon-wide reconnect on forwarded evidence alone.
func (h host) checkForwarded(phones []client, start time.Time) {
	if len(phones) == 0 || !h.memoryOK() || h.flows == nil {
		return
	}
	history := readHistory()
	if history.Incident != nil && start.Unix()-history.Incident.At < 60 {
		return
	}
	first := h.flows(phones)
	if _, ok := repeated(first, nil); !ok {
		return
	}
	time.Sleep(6 * time.Second)
	if !h.memoryOK() {
		return
	}
	next := h.flows(phones)
	if next == nil {
		return
	}
	k, ok := repeated(first, next)
	if !ok {
		return
	}
	h.complete(k, start, func() bool {
		now := h.flows(phones)
		if now == nil || now[k] < next[k] {
			return false
		}
		for other, n := range next {
			if other.peer == k.peer && other.inode != k.inode && first[other] != 0 && n > first[other] && now[other] >= n {
				return true
			}
		}
		return false
	}, true)
}

func recoverTraffic(h host) bool {
	if !h.memoryOK() || h.guard() != "armed" {
		return false
	}
	start := time.Now()
	k, retries := h.confirmLoss(pendingNow, time.Sleep)
	if retries == 0 {
		return false
	}
	return h.complete(k, start, func() bool { return pendingNow()[k] >= retries }, false)
}

func (h host) complete(k pending, start time.Time, still func() bool, forwarded bool) bool {
	if platform.EnsurePrivateDir(accessRAM) != nil {
		return false
	}
	lock, err := platform.TryLockFileNoFollow(accessRAM + "/lock")
	if err != nil {
		return false
	}
	defer lock.Close()
	report := event{At: start.Unix()}
	if forwarded {
		if _, err := os.Stat(accessRAM + "/paused"); !os.IsNotExist(err) {
			return false
		}
		marker, err := os.Lstat("/etc/homenet/ts-exit-boot")
		if err != nil || !marker.Mode().IsRegular() || start.Before(marker.ModTime()) {
			return false
		}
		h.forwardOnly = true
	}
	result := h.repair(k, still, time.Sleep, &report)
	if forwarded && result == "answered" {
		result = "handshake"
	}
	if recoveryResult(result) == "" {
		return false
	}
	report.Elapsed = time.Since(start).Milliseconds()
	report.Result = result
	if p, _ := h.eligible(k.peer); p.addr != "" {
		report.After = p.Path
	}
	history := readHistory()
	history.note(report)
	history.save()
	return true
}
