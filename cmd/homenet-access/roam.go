// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// The two slots deliberately contain no client identity, address or raw
// endpoint data. A successful routine check never erases an incident.
type event struct {
	At      int64  `json:"at"`
	Elapsed int64  `json:"elapsed_ms"`
	Before  string `json:"before"`
	After   string `json:"after,omitempty"`
	Action  string `json:"action"`
	Result  string `json:"result"`
}
type history struct {
	Last     string `json:"last,omitempty"`
	Incident *event `json:"incident,omitempty"`
	Roam     *event `json:"roam,omitempty"`
}

func validPath(path string) bool {
	return path == "direct" || path == "relay" || path == "peer" || path == "unknown"
}
func (e *event) valid(roam bool) bool {
	if e == nil || e.At <= 0 || e.At > 253402300799 || e.Elapsed < 0 || e.Elapsed > 300000 || !validPath(e.Before) || e.After != "" && !validPath(e.After) {
		return false
	}
	if roam {
		return (e.Action == "discover" || e.Action == "observe") && (e.Result == "direct" || e.Result == "relay" || e.Result == "unconfirmed")
	}
	return (e.Action == "rebuild" || e.Action == "discover" || e.Action == "check") && recoveryResult(e.Result) != ""
}
func decodeHistory(data []byte) history {
	var v history
	if json.Unmarshal(data, &v) != nil {
		return history{Last: recoveryResult(string(data))}
	}
	v.Last = recoveryResult(v.Last)
	if !v.Incident.valid(false) {
		v.Incident = nil
	}
	if !v.Roam.valid(true) {
		v.Roam = nil
	}
	return v
}
func readHistory() history {
	b, _ := platform.ReadRegularFile(accessRAM+"/last", 1024)
	return decodeHistory(b)
}
func (v *history) note(e event) {
	if !e.valid(false) {
		return
	}
	v.Last = e.Result
	if e.Result != "answered" {
		v.Incident = &e
	}
}
func (v history) save() bool {
	b, err := json.Marshal(v)
	return err == nil && platform.WritePrivateIfChanged(accessRAM+"/last", b) == nil
}

// These events come from the local daemon, not from the browser. Accept
// only replacements of an IP, never a port change or an initial address list.
// Netmap and CallMeMaybe can each supply half of the change. A previously
// discovered address can outlive the netmap update by several seconds.
func moved(raw string, now time.Time) time.Time {
	var list []struct {
		When     time.Time
		What     string
		From, To json.RawMessage
	}
	if len(raw) > 65536 || json.Unmarshal([]byte(raw), &list) != nil || len(list) > 512 {
		return time.Time{}
	}
	type candidate struct {
		at   time.Time
		ip   netip.Addr
		peer bool
	}
	var removed, added []candidate
	for _, e := range list {
		if age := now.Sub(e.When); age < 0 || age > 45*time.Second {
			continue
		}
		switch e.What {
		case "updateFromNode-new-Endpoints", "handleCallMeMaybe-new-endpoints":
			var dst []netip.AddrPort
			if json.Unmarshal(e.To, &dst) == nil {
				for _, a := range dst {
					if a.IsValid() && a.Port() > 0 && a.Addr().IsGlobalUnicast() {
						added = append(added, candidate{e.When, a.Addr().Unmap(), e.What == "handleCallMeMaybe-new-endpoints"})
					}
				}
			}
		case "deleteEndpointLocked-updateFromNode", "deleteEndpointLocked-handleCallMeMaybe":
			var a netip.AddrPort
			if json.Unmarshal(e.From, &a) == nil && a.IsValid() && a.Port() > 0 && a.Addr().IsGlobalUnicast() {
				removed = append(removed, candidate{e.When, a.Addr().Unmap(), e.What == "deleteEndpointLocked-handleCallMeMaybe"})
			}
		}
	}
	var latest time.Time
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	local := func(ip netip.Addr) bool {
		return ip.IsPrivate() || cgnat.Contains(ip)
	}
	for _, a := range added {
		var replaced time.Time
		same := false
		for _, r := range removed {
			gap := a.at.Sub(r.at).Abs()
			if gap > 20*time.Second || a.ip.BitLen() != r.ip.BitLen() {
				continue
			}
			if a.ip == r.ip {
				same = true
				break
			}
			// A delayed removal or a peer hint alone may just be a
			// rotating public NAT address. Require a local IP replacement.
			if (gap > 5*time.Second || a.peer || r.peer) && !(local(a.ip) && local(r.ip)) {
				continue
			}
			if replaced.IsZero() {
				replaced = a.at
				if r.at.After(a.at) {
					replaced = r.at
				}
			}
		}
		if !same && replaced.After(latest) {
			latest = replaced
		}
	}
	return latest
}

func (h host) mobileChange(now time.Time, prev *event) (client, time.Time) {
	return h.scanMobile(now, prev, &roster{})
}

// Kept separately from the user-facing history. Only per-boot opaque
// device tokens, never Tailscale addresses. A busy peer cannot suppress
// another phone's change at the same instant.
type roster struct {
	Next int
	Seen map[string]int64
}

func (r *roster) remember(p client, when time.Time) {
	if r.Seen == nil {
		r.Seen = make(map[string]int64)
	}
	for k, t := range r.Seen {
		if t < when.Unix()-60 {
			delete(r.Seen, k)
		}
	}
	if len(r.Seen) < 64 {
		r.Seen[p.Token] = when.Unix()
	}
}

func (h host) scanMobile(now time.Time, prev *event, book *roster, live ...*[]client) (client, time.Time) {
	if !h.memoryOK() {
		return client{}, time.Time{}
	}
	raw, ok := h.run("tailscale", "status", "--json")
	var s status
	if !ok || len(raw) > 524288 || json.Unmarshal([]byte(raw), &s) != nil || s.Self == nil || !s.Self.Online || !s.Self.ExitNodeOption || s.BackendState != "Running" {
		return client{}, time.Time{}
	}
	var picked client
	var latest time.Time
	var phones []client
	for _, p := range clients(s, h.file("/proc/sys/kernel/random/boot_id")) {
		if !p.Active || p.Kind != "android" && p.Kind != "ios" || p.Path == "unknown" || p.rx == 0 {
			continue
		}
		phones = append(phones, p)
	}
	if len(live) == 1 {
		*live[0] = phones
	}
	start := book.Next
	if start < 0 || start >= len(phones) {
		start = 0
	}
	book.Next = 0
	if len(phones) > 4 {
		book.Next = (start + 4) % len(phones)
	}
	for i := 0; i < len(phones); i++ {
		if i >= 4 || !h.memoryOK() {
			break
		}
		p := phones[(start+i)%len(phones)]
		body, ok := h.run("tailscale", "debug", "peer-endpoint-changes", p.addr)
		if !ok {
			continue
		}
		t := moved(body, now)
		if t.IsZero() || t.Unix() <= book.Seen[p.Token]+12 || prev != nil && t.Unix() <= prev.At+12 || !latest.IsZero() && !t.Before(latest) {
			continue
		}
		picked, latest = p, t
	}
	return picked, latest
}

func rose(a, b counters, k string) bool { n := delta(a, b, k); return n != nil && *n > 0 }
func checkPath(a, b counters, p, after client, sole bool) string {
	if !sole || p.Token != after.Token || after.rx <= p.rx || after.tx <= p.tx {
		return "unconfirmed"
	}
	rx := delta(a, b, "magicsock_recv_data_derp")
	tx := delta(a, b, "magicsock_send_data_derp")
	if rx == nil || tx == nil {
		return "unconfirmed"
	}
	if after.Path == "direct" && *rx == 0 && *tx == 0 {
		for _, proto := range []string{"ipv4", "ipv6"} {
			if rose(a, b, "magicsock_recv_data_"+proto) && rose(a, b, "magicsock_send_data_"+proto) {
				return "direct"
			}
		}
	}
	if after.Path == "relay" && rose(a, b, "magicsock_recv_data_derp") && rose(a, b, "magicsock_send_data_derp") {
		return "relay"
	}
	return "unconfirmed"
}

func (h host) follow(p client, when time.Time, pause func(time.Duration)) event {
	e := event{At: when.Unix(), Before: p.Path, Action: "observe", Result: "unconfirmed"}
	ip, err := netip.ParseAddr(p.addr)
	if err != nil || !h.memoryOK() {
		return e
	}
	current, alone := h.eligible(ip)
	if current.Token != p.Token || current.addr == "" || !h.memoryOK() {
		return e
	}
	// Never interrupt a working relay or change the preferred exit. On a
	// stale path only ask Tailscale to discover this mobile peer once.
	if current.Path == "relay" || current.Path == "peer" {
		e.Action = "discover"
		h.run("tailscale", "ping", "--until-direct=false", "--c=1", "--timeout=2s", p.addr)
		pause(1500 * time.Millisecond)
		if !h.memoryOK() {
			return e
		}
		current, alone = h.eligible(ip)
		if current.Token != p.Token || !h.memoryOK() {
			return e
		}
	}
	before := h.counters()
	if !h.memoryOK() {
		return e
	}
	// Discovery can answer over UDP even when user data stays relayed.
	// If already direct, observe real traffic without adding a probe.
	if e.Action == "observe" {
		pause(2 * time.Second)
	} else if pingResult(h.run("tailscale", "ping", "--tsmp", "--c=1", "--timeout=2s", p.addr)) < 0 {
		return e
	}
	if !h.memoryOK() {
		return e
	}
	after := h.counters()
	end, only := h.eligible(ip)
	if end.Token != p.Token {
		return e
	}
	e.After = end.Path
	e.Result = checkPath(before, after, current, end, alone && only)
	return e
}

// A local traffic hint is necessary but not sufficient. Keep slow local
// inspection outside the lock. Reject stale events across a withdrawal.
func observeRoam(h host) {
	if !h.memoryOK() || platform.EnsurePrivateDir(accessRAM) != nil {
		return
	}
	now := time.Now()
	var book roster
	raw, _ := platform.ReadRegularFile(accessRAM+"/mobile", 4096)
	if len(raw) > 0 && json.Unmarshal(raw, &book) != nil {
		return
	}
	old := book.Next
	var phones []client
	p, t := h.scanMobile(now, nil, &book, &phones)
	if old != book.Next {
		b, _ := json.Marshal(book)
		_ = platform.WritePrivateIfChanged(accessRAM+"/mobile", b)
	}
	if p.addr == "" {
		h.checkForwarded(phones, now)
		return
	}
	if !h.memoryOK() {
		return
	}
	lock, err := platform.TryLockFileNoFollow(accessRAM + "/lock")
	if err != nil {
		return
	}
	defer lock.Close()
	marker, err := os.Lstat("/etc/homenet/ts-exit-boot")
	if err != nil || !marker.Mode().IsRegular() || t.Before(marker.ModTime()) || h.guard() != "armed" {
		return
	}
	last := readHistory()
	if time.Since(t) > 45*time.Second || time.Since(t) < 0 || !h.memoryOK() {
		return
	}
	book.remember(p, t)
	if book.Seen[p.Token] != t.Unix() {
		return
	}
	b, _ := json.Marshal(book)
	if platform.WritePrivateIfChanged(accessRAM+"/mobile", b) != nil {
		return
	}
	e := h.follow(p, t, time.Sleep)
	e.Elapsed = time.Since(t).Milliseconds()
	if e.valid(true) && (last.Roam == nil || last.Roam.At <= e.At) {
		last.Roam = &e
		last.save()
	}
}
