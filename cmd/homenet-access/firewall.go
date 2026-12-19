// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Use netifd's current devices, not board names. Never grant another
// interface WAN access just because it shares a zone with Tailscale.
type route struct {
	from, to, name    string
	live, owned, busy bool
}

func (r route) canAdd() bool {
	return r.from != "" && r.to != "" && r.from != r.to && !r.live && !r.owned && !r.busy
}

// A section reserved for this node cannot be confused with a user's
// manually named forwarding or a forwarding belonging to another login.
func ownedName(id string) string {
	digest := sha256.Sum256([]byte("homenet-exit:" + id))
	return fmt.Sprintf("hn_ts_%x", digest[:8])
}

var zoneName = regexp.MustCompile("^[a-zA-Z0-9_]{1,15}$")

type options map[string][]string

func config(raw string) map[string]options {
	out := map[string]options{}
	for _, l := range strings.Split(raw, "\n") {
		key, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		name, k, _ := strings.Cut(strings.TrimPrefix(key, "firewall."), ".")
		if out[name] == nil {
			out[name] = options{}
		}
		for _, x := range strings.Fields(v) {
			out[name][k] = append(out[name][k], strings.Trim(x, "'"))
		}
	}
	return out
}
func (o options) one(k string) string {
	if len(o[k]) == 1 {
		return o[k][0]
	}
	return ""
}

func (h host) inspect(ips []string, id string) route {
	r := route{name: ownedName(id)}
	// Tailscale's kernel tunnel may have a non-default name.
	addrs, ok := h.run("ip", "-o", "-4", "addr", "show")
	if !ok {
		return r
	}
	tun := ""
	for _, l := range strings.Split(addrs, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[2] != "inet" {
			continue
		}
		for _, a := range ips {
			if f[3] == a+"/32" {
				if tun != "" {
					return r
				}
				tun = f[1]
			}
		}
	}
	if tun == "" {
		return r
	}
	raw, ok := h.run("uci", "-q", "show", "firewall")
	if !ok {
		return r
	}
	cfg := config(raw)
	own := cfg[r.name]
	if own != nil {
		if len(own) != 3 || own.one("") != "forwarding" || !zoneName.MatchString(own.one("src")) || !zoneName.MatchString(own.one("dest")) {
			r.busy = true
			return r
		}
		r.owned = true
		r.from = own.one("src")
		r.to = own.one("dest")
	}
	var data struct {
		Interface []struct {
			Interface string
			Device    string `json:"l3_device"`
			Up        bool
			Route     []struct {
				Target string
				Mask   int
				Table  int
			}
		}
	}
	net, ok := h.run("ubus", "call", "network.interface", "dump")
	if !ok || json.Unmarshal([]byte(net), &data) != nil {
		return r
	}
	devices := map[string]string{}
	uplinks := map[string]bool{}
	for _, i := range data.Interface {
		if !i.Up || i.Device == "" {
			continue
		}
		devices[i.Interface] = i.Device
		for _, p := range i.Route {
			if p.Mask == 0 && (p.Target == "0.0.0.0" || p.Target == "::") && (p.Table == 0 || p.Table == 254) && i.Device != tun {
				uplinks[i.Device] = true
			}
		}
	}
	from, to := "", ""
	for _, z := range cfg {
		if z.one("") != "zone" || z.one("enabled") == "0" {
			continue
		}
		zone := z.one("name")
		list := append([]string{}, z["device"]...)
		for _, n := range z["network"] {
			list = append(list, devices[n])
		}
		for _, dev := range list {
			if dev == tun {
				if from != "" && from != zone || !zoneName.MatchString(zone) {
					return r
				}
				from = zone
				for _, other := range list {
					if other != tun {
						return r
					}
				}
				if len(z["subnet"]) > 0 {
					return r
				}
			}
			if uplinks[dev] {
				if to != "" && to != zone || !zoneName.MatchString(zone) {
					return r
				}
				// Never open a mixed LAN/uplink zone just because one of its
				// devices has a default route.
				for _, member := range list {
					if member != "" && !uplinks[member] {
						return r
					}
				}
				if len(z["subnet"]) > 0 {
					return r
				}
				to = zone
			}
		}
	}
	if from == "" || to == "" || from == to {
		return r
	}
	if r.owned && (r.from != from || r.to != to) {
		r.busy = true
		return r
	}
	r.from = from
	r.to = to
	r.live = h.forwardingRule(from, to)
	if !r.live && !r.owned {
		for _, f := range cfg {
			if f.one("") == "forwarding" && f.one("src") == from && f.one("dest") == to {
				// Do not override a disabled or currently unloaded user rule.
				r.from = ""
				r.to = ""
			}
		}
	}
	return r
}

func (h host) forwardingRule(from, to string) bool {
	if raw, ok := h.run("nft", "list", "chain", "inet", "fw4", "forward_"+from); ok {
		for _, l := range strings.Split(raw, "\n") {
			f := strings.Fields(l)
			if len(f) >= 2 && f[0] == "jump" && f[1] == "accept_to_"+to {
				return true
			}
		}
		return false
	}
	for _, cmd := range []string{"iptables", "ip6tables"} {
		lines, ok := h.run(cmd, "-t", "filter", "-S", "zone_"+from+"_forward")
		if !ok || !strings.Contains(lines+"\n", " -j zone_"+to+"_dest_ACCEPT\n") {
			return false
		}
	}
	return true
}

// UCI deltas have a private directory. Never commit edits waiting in LuCI.
// Some older builds silently succeed on an unknown -t without doing any
// work. Probe by reading back the same package before staging anything.
// Only add/remove the exact named section, leaving existing user rules alone.
func (h host) forward(r route, on bool, dir string) bool {
	if !zoneName.MatchString(r.from) || !zoneName.MatchString(r.to) || r.from == r.to || !h.clean() {
		return false
	}
	raw, ok := h.run("uci", "-q", "show", "firewall")
	if !ok {
		return false
	}
	own := config(raw)[r.name]
	section := "firewall." + r.name
	stage, commit := "-t", "-t"
	if check, read := h.run("uci", stage, dir, "-q", "show", "firewall"); !read || check != raw {
		if check != "" {
			return false
		}
		// -P alone suppresses commits. -p loads our private changes for
		// commit, but leaves them on disk. Give rollback a fresh directory.
		stage, commit = "-P", "-p"
		tmp, err := os.MkdirTemp(dir, "legacy-")
		if err != nil {
			return false
		}
		defer os.RemoveAll(tmp)
		dir = tmp
		if check, read := h.run("uci", stage, dir, "-q", "show", "firewall"); !read || check != raw {
			return false
		}
	}
	edit := func(op, arg string) bool {
		out, ok := h.run("uci", stage, dir, op, arg)
		return ok && out == ""
	}
	if on {
		if own != nil || !edit("set", section+"=forwarding") || !edit("set", section+".src="+r.from) || !edit("set", section+".dest="+r.to) {
			return false
		}
	} else if len(own) != 3 || own.one("") != "forwarding" || own.one("src") != r.from || own.one("dest") != r.to || !edit("delete", section) {
		return false
	}
	latest, readOK := h.run("uci", "-q", "show", "firewall")
	if !readOK || latest != raw || !h.clean() {
		return false
	}
	if out, ok := h.run("uci", commit, dir, "commit", "firewall"); !ok || out != "" {
		return false
	}
	applied, ok := h.run("uci", "-q", "show", "firewall")
	got := config(applied)[r.name]
	if !ok || on && (len(got) != 3 || got.one("") != "forwarding" || got.one("src") != r.from || got.one("dest") != r.to) || !on && got != nil {
		return false
	}
	if _, ok := h.run("/etc/init.d/firewall", "reload"); !ok {
		return false
	}
	return h.forwardingRule(r.from, r.to) == on
}
