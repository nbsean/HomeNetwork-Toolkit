// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"net/netip"
	"regexp"
	"strings"
)

var ethernet = regexp.MustCompile("^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")

// A picker entry is pinned to an exact reservation. The browser never
// receives the hardware address. A failed lookup must not turn a pin into
// a manual, unrestricted /32.
type directory struct {
	Hosts map[string]string `json:"hosts"`
	Pins  map[string]string `json:"pins"`
}

func bindingIndex(rows map[string]section, lan []netip.Prefix, owner string) directory {
	hosts := reservations(rows, lan)
	pins := map[string]string{}
	for _, r := range rows {
		ip := r.get("ip")
		if _, ok := hosts[ip]; !ok || r.get("ignore") == "1" || r.get("disabled") == "1" || r.get("enabled") == "0" {
			continue
		}
		mac := strings.ToLower(r.get("mac"))
		if len(r.list("mac")) == 1 {
			mac = strings.ToLower(r.list("mac")[0])
		}
		if !ethernet.MatchString(mac) || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
			delete(hosts, ip)
			continue
		}
		pins[ip+"/32"] = sum(owner + "|" + ip + "|" + mac)
	}
	return directory{hosts, pins}
}
func liveBindings(lan string) directory {
	return bindingIndex(sections("dhcp", "host"), addresses(lan), lan)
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
		if chosen {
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
