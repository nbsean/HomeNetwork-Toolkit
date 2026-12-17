// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

var ethernet = regexp.MustCompile("^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")

// A picker entry is pinned to an exact reservation. The browser never
// receives the hardware address. A failed lookup must not turn a pin into
// a manual, unrestricted /32.
type directory struct {
	Hosts   map[string]string `json:"hosts"`
	Pins    map[string]string `json:"pins"`
	Omitted int               `json:"omitted,omitempty"`
}

// Revalidate the exact saved reservations even if they are outside the
// first 64 picker entries. Never treat an ambiguous IP as a device.
func bindingIndex(rows map[string]section, lan []netip.Prefix, owner string, wanted map[string]bool) directory {
	byIP := map[netip.Addr]section{}
	for _, r := range rows {
		ip := r.get("ip")
		if wanted != nil && !wanted[ip+"/32"] {
			continue
		}
		if r.get("ignore") == "1" || r.get("disabled") == "1" || r.get("enabled") == "0" {
			continue
		}
		a, e := netip.ParseAddr(ip)
		if e != nil || !a.Is4() || !a.IsPrivate() {
			continue
		}
		if _, seen := byIP[a]; seen {
			byIP[a] = nil
			continue
		}
		// Keep a tombstone even for invalid rows so a duplicate IP can
		// never become eligible because of map iteration order.
		byIP[a] = nil
		macs := r.list("mac")
		if len(macs) != 1 {
			continue
		}
		mac := strings.ToLower(macs[0])
		if !ethernet.MatchString(mac) || mac == "00:00:00:00:00:00" || strings.ContainsRune("13579bdf", rune(mac[1])) {
			continue
		}
		local, ok := false, false
		for _, p := range lan {
			local = local || p.Addr() == a
			ok = ok || p.Contains(a)
		}
		if ok && !local {
			byIP[a] = r
		}
	}
	out := directory{Hosts: map[string]string{}, Pins: map[string]string{}}
	addrs := make([]netip.Addr, 0, len(byIP))
	for a, r := range byIP {
		if r != nil {
			addrs = append(addrs, a)
		}
	}
	if wanted == nil && len(addrs) > 64 {
		sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
		out.Omitted = len(addrs) - 64
		addrs = addrs[:64]
	}
	for _, a := range addrs {
		r := byIP[a]
		ip, name := a.String(), r.get("name")
		if !safeName.MatchString(name) {
			name = ""
		}
		out.Hosts[ip] = name
		out.Pins[ip+"/32"] = sum(owner + "|" + ip + "|" + strings.ToLower(r.list("mac")[0]))
	}
	return out
}

func liveBindings(lan string, wanted map[string]bool) directory {
	return bindingIndex(sections("dhcp", "host"), addresses(lan), lan, wanted)
}

func savedPins(ps profiles, lan string) map[string]bool {
	wanted := map[string]bool{}
	for _, p := range ps {
		if p.LAN == lan {
			for _, g := range p.Clients {
				for n := range g.Pins {
					wanted[n] = true
				}
			}
		}
	}
	return wanted
}

func hasPins(p profile) bool {
	for _, g := range p.Clients {
		if len(g.Pins) > 0 {
			return true
		}
	}
	return false
}
func pinUpdate(u update, p profile, l link, now map[string]string) profile {
	next := u.apply(p, l)
	g, ok := next.Clients[u.Peer]
	if !ok {
		need(len(u.Pins) == 0, "unexpected pin")
		return next
	}
	previous := p.Clients[u.Peer]
	pins := map[string]string{}
	for _, n := range u.LAN {
		t, chosen := u.Pins[n]
		if chosen && t == "keep" {
			// A rename must not drop a suspended reservation. Preserve the
			// old identity only, never bind the new occupant of this IP.
			old := previous.Pins[n]
			need(previous.Identity == g.Identity && old != "" && now[n] != old, "stale grant")
			pins[n] = old
		} else if chosen {
			need(t != "" && now[n] == t, "stale grant")
			pins[n] = t
		} else if previous.Identity == g.Identity && previous.Pins[n] != "" {
			need(now[n] == previous.Pins[n], "stale grant")
			pins[n] = previous.Pins[n]
		}
	}
	for n := range u.Pins {
		need(pins[n] != "", "unexpected pin")
	}
	for n := range pins {
		for _, other := range u.LAN {
			need(n == other || !network(other).Contains(network(n).Addr()), "overlapping manual network")
		}
	}
	g.Pins = pins
	next.Clients[u.Peer] = g
	return next
}
func filterBindings(v *view, p profile, l link, now map[string]string) {
	for h, nets := range v.Clients {
		g := p.Clients[h]
		if g.Identity != l.Peers[h] {
			continue
		}
		live := []string{}
		for _, n := range nets {
			if t, ok := g.Pins[n]; ok && (t == "" || now[n] != t) {
				if v.Suspended == nil {
					v.Suspended = map[string][]string{}
				}
				v.Suspended[h] = append(v.Suspended[h], n)
				continue
			}
			live = append(live, n)
		}
		v.Clients[h] = live
	}
}
func staleGrants(p profile, l link) []string {
	need(l.Server == p.Server, "interface changed")
	var out []string
	for _, h := range keys(p.Clients) {
		if l.Peers[h] == "" || l.Peers[h] != p.Clients[h].Identity {
			out = append(out, h)
		}
	}
	return out
}
