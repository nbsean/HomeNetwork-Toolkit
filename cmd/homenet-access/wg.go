// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/accesspolicy"
)

type wireguard struct{}

func (wireguard) devices() []string { return strings.Fields(run("wg", "show", "interfaces")) }
func (wireguard) checkAttach(d string) {
	for _, path := range []string{"/var/run/homenet-wg/" + d, "/etc/homenet/wg-guard/" + d + ".json"} {
		need(!exists(path), "remove legacy guard first")
	}
}
func (wireguard) handshake(d, identity string) int64 {
	now := time.Now().Unix()
	for _, line := range strings.Split(run("wg", "show", iface(d), "latest-handshakes"), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || sum(f[0]) != identity {
			continue
		}
		t, e := strconv.ParseInt(f[1], 10, 64)
		if e == nil && t > 0 && t <= now {
			return now - t
		}
	}
	return -1
}
func (wireguard) discover(dev string) link {
	get := func(k string) string { return run("wg", "show", iface(dev), k) }
	pub := get("public-key")
	need(len(pub) == 44, "missing WG identity")
	addr := strings.Fields(run("ip", "-o", "-4", "addr", "show", "dev", dev, "scope", "global"))
	need(len(addr) > 3 && strings.Count(strings.Join(addr, " "), " inet ") == 1, "WG gateway")
	gw := strings.Split(addr[3], "/")[0]
	l := link{sum(pub), gw, map[string]string{}, nil}
	for _, row := range strings.Split(get("allowed-ips"), "\n") {
		if row == "" {
			continue
		}
		f := strings.Fields(row)
		need(len(f) == 2 && len(f[0]) == 44, "single WG address required")
		p := network(f[1])
		h := p.Addr().String()
		need(p.Bits() == 32 && h != gw && l.Peers[h] == "", "unique WG /32 required")
		l.Peers[h] = sum(f[0])
	}
	need(len(l.Peers) <= 32, "WG peer limit")
	local := get("listen-port")
	l.endpoints(local, get("endpoints"))
	return l
}

// allowed-ips and endpoints come from two separate reads. Do not combine
// the addresses of a departed peer with an exception for its replacement.
func (l *link) endpoints(local, raw string) {
	n, e := strconv.ParseUint(local, 10, 16)
	need(e == nil && n > 0, "listen port")
	pending := make(map[string]bool, len(l.Peers))
	for _, id := range l.Peers {
		pending[id] = true
	}
	for _, row := range strings.Split(raw, "\n") {
		if row == "" {
			continue
		}
		f := strings.Fields(row)
		need(len(f) == 2, "endpoint")
		id := sum(f[0])
		need(pending[id], "invalid peer identity")
		delete(pending, id)
		if f[1] == "(none)" {
			continue
		}
		a, e := netip.ParseAddrPort(f[1])
		need(e == nil && a.Addr().Is4() && a.Port() != 0, "IPv4 endpoint required")
		ip := a.Addr()
		if ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix(accesspolicy.Carrier).Contains(ip) {
			l.Outer = append(l.Outer, endpoint{ip.String(), strconv.Itoa(int(a.Port())), local})
		}
	}
	need(len(pending) == 0, "invalid peer identity")
	sort.Slice(l.Outer, func(i, j int) bool { return encode(l.Outer[i]) < encode(l.Outer[j]) })
}
