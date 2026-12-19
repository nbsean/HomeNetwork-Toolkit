// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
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
	if !alone || p.Path != "relay" || discovery != -1 || before["magicsock_num_derp_conns"] != 1 || !h.memoryOK() {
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
	case "answered", "resumed", "reconnected", "unconfirmed":
		return s
	}
	return ""
}

func recoverTraffic(h host) bool {
	if !h.memoryOK() || h.guard() != "armed" {
		return false
	}
	start := time.Now()
	k, retries := h.confirmLoss(pendingNow, time.Sleep)
	if retries == 0 || platform.EnsurePrivateDir(accessRAM) != nil {
		return false
	}
	lock, err := platform.TryLockFileNoFollow(accessRAM + "/lock")
	if err != nil {
		return false
	}
	defer lock.Close()
	report := event{At: start.Unix()}
	result := h.repair(k, func() bool { return pendingNow()[k] >= retries }, time.Sleep, &report)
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
