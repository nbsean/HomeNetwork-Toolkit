// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
)

var safeName = regexp.MustCompile(`^[\pL\pN _().-]{0,24}$`)

func label(s string) string {
	s = strings.TrimSpace(s)
	need(safeName.MatchString(s), "invalid label")
	return s
}

type section map[string]any

func (s section) get(k string) string { v, _ := s[k].(string); return v }
func (s section) list(k string) []string {
	if a, ok := s[k].([]any); ok {
		var r []string
		for _, v := range a {
			if x, ok := v.(string); ok {
				r = append(r, x)
			}
		}
		return r
	}
	return strings.Fields(s.get(k))
}
func sections(config, kind string) map[string]section {
	args := map[string]string{"config": config}
	if kind != "" {
		args["type"] = kind
	}
	raw := run("ubus", "call", "uci", "get", encode(args))
	var doc struct{ Values map[string]section }
	need(len(raw) < 1<<20 && json.Unmarshal([]byte(raw), &doc) == nil && doc.Values != nil, "missing UCI")
	return doc.Values
}
func lanDevice() string {
	var info struct {
		Up     bool
		Device string `json:"l3_device"`
	}
	need(json.Unmarshal([]byte(run("ubus", "call", "network.interface.lan", "status")), &info) == nil && info.Up, "LAN unavailable")
	return iface(info.Device)
}
func addresses(dev string) []netip.Prefix {
	var out []netip.Prefix
	for _, line := range strings.Split(run("ip", "-o", "-4", "addr", "show", "dev", iface(dev), "scope", "global"), "\n") {
		f := strings.Fields(line)
		if len(f) > 3 {
			if p, e := netip.ParsePrefix(f[3]); e == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// Only show unique fixed IPv4 reservations on this LAN. Never export MAC
// addresses, leases, router IPs, or arbitrary DHCP options to browsers.
func reservations(rows map[string]section, lan []netip.Prefix) map[string]string {
	out := map[string]string{}
	seen := map[string]bool{}
	for _, r := range rows {
		ip := r.get("ip")
		a, e := netip.ParseAddr(ip)
		if e != nil || !a.Is4() || !a.IsPrivate() || r.get("ignore") == "1" || r.get("disabled") == "1" || r.get("enabled") == "0" {
			continue
		}
		if seen[ip] {
			delete(out, ip)
			continue
		}
		seen[ip] = true
		if len(r.list("mac")) != 1 || r.list("mac")[0] == "*" {
			continue
		}
		local, ok := false, false
		for _, p := range lan {
			local = local || p.Addr() == a
			ok = ok || p.Contains(a)
		}
		if !ok || local || len(out) >= 64 {
			continue
		}
		name := r.get("name")
		if !safeName.MatchString(name) {
			name = ""
		}
		out[ip] = name
	}
	return out
}
func zoneFor(dev string, rows map[string]section) string {
	zone := ""
	deny := func(v string) bool { return v == "DROP" || v == "REJECT" }
	for _, s := range rows {
		if s.get(".type") != "zone" || s.get("enabled") == "0" {
			continue
		}
		members := append(s.list("device"), s.list("network")...)
		for _, m := range members {
			if m == dev {
				need(len(members) == 1 && zone == "" && deny(s.get("input")) && deny(s.get("forward")), "dedicated zone required")
				zone = s.get("name")
			}
		}
	}
	need(nameRX.MatchString(zone) && zone != "lan" && zone != "wan", "dedicated zone required")
	for _, r := range rows {
		if r.get("enabled") == "0" {
			continue
		}
		switch r.get(".type") {
		case "rule", "redirect", "forwarding":
			if r.get("src") == zone || r.get("src") == "*" || r.get("dest") == zone {
				need(deny(r.get("target")), "zone has exceptions")
			}
		}
	}
	return zone
}
func isolated(dev string, fw4 bool) string {
	z := zoneFor(dev, sections("firewall", ""))
	for _, path := range []string{"input", "forward"} {
		if fw4 {
			s := run("nft", "list", "chain", "inet", "fw4", path)
			need(strings.Contains(s, "iifname "+encode(dev)+" jump "+path+"_"+z+" "), "inactive firewall zone")
		} else {
			s := run("iptables", "-w", "3", "-S", strings.ToUpper(path))
			need(strings.Contains(s, "-i "+dev+" -j zone_"+z+"_"+path), "inactive firewall zone")
		}
	}
	return z
}
