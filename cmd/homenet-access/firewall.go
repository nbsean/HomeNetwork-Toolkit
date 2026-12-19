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
	second            string
	// Bit 0 is the primary (or shared) zone. Bit 1 is a distinct IPv6 zone.
	present, ours, need uint8
}

func (r route) canAdd() bool {
	return r.from != "" && r.to != "" && r.from != r.to && r.need != 0 && !r.owned && !r.busy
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
	// Reserve both names. An ambiguous topology cannot authorize removing
	// an existing rule, even when the user is only withdrawing the exit.
	for _, n := range []string{r.name, r.name + "_6"} {
		if cfg[n] != nil {
			r.busy = true
		}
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
	uplinks := map[string]uint8{}
	for _, i := range data.Interface {
		if !i.Up || i.Device == "" {
			continue
		}
		devices[i.Interface] = i.Device
		for _, p := range i.Route {
			if p.Mask != 0 || (p.Table != 0 && p.Table != 254) || i.Device == tun {
				continue
			}
			switch p.Target {
			case "0.0.0.0":
				uplinks[i.Device] |= 1
			case "::":
				uplinks[i.Device] |= 2
			}
		}
	}
	from := ""
	var dst, shared [2]string
	var specificDev, sharedDev [2]map[string]bool
	names := map[string]bool{}
	var required uint8
	for _, mask := range uplinks {
		required |= mask
	}
	for _, z := range cfg {
		if z.one("") != "zone" || z.one("enabled") == "0" {
			continue
		}
		zone := z.one("name")
		if zone != "" && names[zone] {
			return r
		}
		names[zone] = true
		list := append([]string{}, z["device"]...)
		for _, n := range z["network"] {
			list = append(list, devices[n])
		}
		var mask uint8
		hasTun, mixed := false, false
		for _, dev := range list {
			if dev == tun {
				hasTun = true
			}
			if dev != "" && uplinks[dev] == 0 {
				mixed = true
			}
			mask |= uplinks[dev]
		}
		if !hasTun && mask == 0 {
			continue
		}
		if !zoneName.MatchString(zone) || len(z["subnet"]) != 0 || len(z["family"]) > 1 {
			return r
		}
		family := z.one("family")
		if hasTun {
			if from != "" || family != "" && family != "any" {
				return r
			}
			for _, dev := range list {
				if dev != tun {
					return r
				}
			}
			from = zone
			continue
		}
		if mixed {
			return r
		}
		switch family {
		case "ipv4":
			mask &= 1
		case "ipv6":
			mask &= 2
		case "", "any":
		default:
			return r
		}
		for i := range dst {
			if mask&(1<<i) == 0 {
				continue
			}
			d := map[string]bool{}
			for _, dev := range list {
				if uplinks[dev]&(1<<i) != 0 {
					d[dev] = true
				}
			}
			if family == "" || family == "any" {
				if shared[i] != "" {
					return r
				}
				shared[i], sharedDev[i] = zone, d
			} else {
				if dst[i] != "" {
					return r
				}
				dst[i], specificDev[i] = zone, d
			}
		}
	}
	// A family-specific zone may refine a shared zone on the same link.
	// Two independent uplinks must not be resolved by map iteration order.
	for i := range dst {
		if dst[i] == "" {
			dst[i] = shared[i]
			continue
		}
		if shared[i] == "" {
			continue
		}
		if len(sharedDev[i]) != len(specificDev[i]) {
			return r
		}
		for d := range sharedDev[i] {
			if !specificDev[i][d] {
				return r
			}
		}
	}
	if from == "" || required == 0 || required&1 != 0 && dst[0] == "" || required&2 != 0 && dst[1] == "" || from == dst[0] || from == dst[1] {
		return r
	}
	if dst[0] == "" {
		dst[0], dst[1] = dst[1], ""
	}
	if dst[0] == dst[1] {
		dst[1] = ""
	}
	r.from, r.to, r.second = from, dst[0], dst[1]
	r.busy = false
	for i, to := range dst {
		n := r.section(i)
		own := cfg[n]
		if own != nil {
			if to == "" || !matchesForward(own, from, to) {
				r.busy = true
				return r
			}
			r.ours |= 1 << i
		}
		if to == "" {
			continue
		}
		if h.forwardingRule(from, to, r.family(i)) ||
			i == 1 && own == nil && shared[1] == dst[0] && r.present&1 != 0 &&
				h.forwardingRule(from, dst[0], "") && h.coversDevices(dst[0], specificDev[1]) {
			r.present |= 1 << i
			continue
		}
		r.need |= 1 << i
		if own == nil {
			for _, f := range cfg {
				if f.one("") == "forwarding" && f.one("src") == from && f.one("dest") == to {
					r.busy = true
					return r
				}
			}
		}
	}
	r.live = r.need == 0
	r.owned = r.ours != 0
	return r
}

func (r route) section(i int) string {
	if i == 1 {
		return r.name + "_6"
	}
	return r.name
}
func (r route) family(i int) string {
	if r.second == "" {
		return ""
	}
	if i == 0 {
		return "ipv4"
	}
	return "ipv6"
}
func matchesForward(o options, from, to string) bool {
	return len(o) == 3 && o.one("") == "forwarding" && o.one("src") == from && o.one("dest") == to
}

// A family-specific UCI alias does not imply a missing forwarding.
// Only trust a family-neutral fw4 path to every actual shared uplink.
func (h host) coversDevices(zone string, want map[string]bool) bool {
	raw, ok := h.run("nft", "list", "chain", "inet", "fw4", "accept_to_"+zone)
	if !ok || len(want) == 0 {
		return false
	}
	hit := map[string]bool{}
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(strings.SplitN(l, " comment ", 2)[0])
		if l == "" || strings.HasPrefix(l, "table ") || strings.HasPrefix(l, "chain ") || l == "}" {
			continue
		}
		if strings.Contains(l, " ct state invalid ") && strings.HasSuffix(l, " drop") {
			continue
		}
		if strings.HasPrefix(l, "meta nfproto ipv4 ") || strings.HasPrefix(l, "ip ") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 3 || f[0] != "oifname" || f[len(f)-1] != "accept" {
			return false
		}
		f = f[1 : len(f)-1]
		if n := len(f); n >= 5 && f[n-5] == "counter" && f[n-4] == "packets" && f[n-2] == "bytes" {
			f = f[:n-5]
		}
		if n := len(f); n > 2 && f[0] == "{" && f[n-1] == "}" {
			f = f[1 : n-1]
		} else if n != 1 {
			return false
		}
		for _, d := range f {
			d = strings.TrimSuffix(d, ",")
			if len(d) < 3 || d[0] != '"' || d[len(d)-1] != '"' {
				return false
			}
			d = d[1 : len(d)-1]
			if want[d] {
				hit[d] = true
			}
		}
		if len(hit) == len(want) {
			return true
		}
	}
	return false
}

func (h host) forwardingRule(from, to, family string) bool {
	if raw, ok := h.run("nft", "list", "chain", "inet", "fw4", "forward_"+from); ok {
		for _, l := range strings.Split(raw, "\n") {
			f := strings.Fields(strings.SplitN(l, " comment ", 2)[0])
			if family != "" && len(f) >= 3 && f[0] == "meta" && f[1] == "nfproto" && f[2] == family {
				f = f[3:]
			}
			if len(f) >= 3 && f[0] == "counter" && f[1] == "packets" && len(f) >= 5 && f[3] == "bytes" {
				f = f[5:]
			}
			if len(f) > 0 && (f[0] == "drop" || f[0] == "reject" || f[0] == "return") {
				return false
			}
			if len(f) == 2 && f[0] == "jump" && f[1] == "accept_to_"+to {
				return true
			}
		}
		return false
	}
	for _, cmd := range []string{"iptables", "ip6tables"} {
		if (cmd == "iptables" && family == "ipv6") || (cmd == "ip6tables" && family == "ipv4") {
			continue
		}
		lines, ok := h.run(cmd, "-t", "filter", "-S", "zone_"+from+"_forward")
		if !ok || !strings.Contains("\n"+lines+"\n", "\n-A zone_"+from+"_forward -j zone_"+to+"_dest_ACCEPT\n") {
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
	cfg := config(raw)
	mask := r.need
	if !on {
		mask = r.ours
	}
	if r.busy || mask == 0 || mask > 3 {
		return false
	}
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
	for i, to := range []string{r.to, r.second} {
		if mask&(1<<i) == 0 {
			continue
		}
		if !zoneName.MatchString(to) || r.from == to {
			return false
		}
		key := r.section(i)
		section := "firewall." + key
		if on {
			for _, f := range cfg {
				if f.one("") == "forwarding" && f.one("src") == r.from && f.one("dest") == to {
					return false
				}
			}
			if cfg[key] != nil || !edit("set", section+"=forwarding") || !edit("set", section+".src="+r.from) || !edit("set", section+".dest="+to) {
				return false
			}
		} else if !matchesForward(cfg[key], r.from, to) || !edit("delete", section) {
			return false
		}
	}
	latest, readOK := h.run("uci", "-q", "show", "firewall")
	if !readOK || latest != raw || !h.clean() {
		return false
	}
	if out, ok := h.run("uci", commit, dir, "commit", "firewall"); !ok || out != "" {
		return false
	}
	applied, ok := h.run("uci", "-q", "show", "firewall")
	if !ok {
		return false
	}
	cfg = config(applied)
	for i, to := range []string{r.to, r.second} {
		if mask&(1<<i) == 0 {
			continue
		}
		got := cfg[r.section(i)]
		if on && !matchesForward(got, r.from, to) || !on && got != nil {
			return false
		}
	}
	if _, ok := h.run("/etc/init.d/firewall", "reload"); !ok {
		return false
	}
	for i, to := range []string{r.to, r.second} {
		if mask&(1<<i) != 0 && h.forwardingRule(r.from, to, r.family(i)) != on {
			return false
		}
	}
	return true
}
