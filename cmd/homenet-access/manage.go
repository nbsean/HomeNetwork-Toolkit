// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"io"
	"net/netip"
	"os"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

type request struct {
	Action   string `json:"action"`
	Device   string `json:"device"`
	Revision string `json:"revision"`
	Peer     string `json:"peer"`
	Confirm  bool   `json:"confirm"`
	Offset   int    `json:"offset"`
}

func summary(ps profiles) map[string]any {
	active := map[string]string{}
	for d, p := range ps {
		active[d] = sum(encode(p))
	}
	available := []string{}
	devices := candidates()
	for _, dev := range keys(devices) {
		_, supported := adapters[devices[dev]].(managedAdapter)
		if supported && len(available) < 16 && devices[dev] != "" && ps[dev].Kind == "" {
			available = append(available, dev)
		}
	}
	waiting := false
	if len(ps) > 0 {
		_, e := os.Stat(ram + "/waiting")
		waiting = e == nil
	}
	return map[string]any{"managed": active, "available": available, "waiting": waiting}
}

// Keep the legacy stage for older consoles. Never expose command output or
// device identifiers from a failed preflight over RPC.
func accessDetail(out map[string]any, failure any) {
	s, _ := failure.(string)
	switch s {
	case "dedicated zone required":
		out["detail"] = "dedicated"
	case "zone has exceptions":
		out["detail"] = "exceptions"
	case "inactive firewall zone":
		out["detail"] = "inactive"
	case "missing WG identity", "invalid peer identity", "invalid interface identity", "interface changed":
		out["detail"] = "identity"
	case "no active peers":
		out["detail"] = "no_peers"
	case "LAN overlap":
		out["detail"] = "overlap"
	}
}

func preview(ps profiles, d string, fw4 bool) (profile, link, map[string]any) {
	out := map[string]any{"ready": false, "fw4": fw4}
	var selected profile
	var l link
	stage := "zone"
	err := attempt(func() {
		need(len(ps) < 16 && ps[d].Kind == "", "interface already managed")
		owners := candidates()
		kind := owners[d]
		a := driver(kind)
		a.checkAttach(d)
		z := isolated(d, fw4)
		stage = "lan"
		lan := lanDevice()
		subnet := addresses(lan)
		need(lan != d && len(subnet) > 0, "LAN unavailable")
		stage = "peers"
		o := observe(nil, fw4)
		o.owners = owners
		l = o.device(d, profile{Kind: kind})
		need(len(l.Peers) > 0, "no active peers")
		for _, n := range subnet {
			need(!n.Contains(netip.MustParseAddr(l.Gateway)), "LAN overlap")
			for h := range l.Peers {
				need(!n.Contains(netip.MustParseAddr(h)), "LAN overlap")
			}
		}
		stage = "route"
		selected = profile{kind, l.Server, lan, map[string]grant{}}
		next := copyProfiles(ps)
		next[d] = selected
		o.core = inspect(fw4)
		p, v, fault := o.compile(next, true)
		need(fault == nil && v[d].Revision == revision(d, selected, l), "route unavailable")
		stage = "tools"
		for _, tool := range []string{"iptables-save", "iptables-restore"} {
			need(fw4 || platform.LookPath(tool) != "", "missing firewall tools")
		}
		need(exists("/etc/init.d/homenet-access"), "missing service")
		readRules(fw4)
		count := 0
		for _, r := range p {
			count += len(r)
		}
		out["rules"] = count
		out["peers"] = len(l.Peers)
		out["lan"] = lan
		out["zone"] = z
		out["revision"] = sum(encode([]any{v[d].Revision, ps, z, fw4, p}))
		out["ready"] = true
	})
	if err != nil {
		out["reason"] = stage
		accessDetail(out, err)
	}
	return selected, l, out
}
func copyProfiles(ps profiles) profiles {
	next := profiles{}
	for d, p := range ps {
		next[d] = p
	}
	return next
}

// Configured OpenWrt flow offload, not proof of driver support or of an
// individual connection bypassing the firewall. Reuse the isolation read.
func offload(rows map[string]section) string {
	var defaults section
	for _, s := range rows {
		if s.get(".type") == "defaults" {
			if defaults != nil {
				return "unknown"
			}
			defaults = s
		}
	}
	hw, set := defaults["flow_offloading_hw"]
	switch defaults.get("flow_offloading") {
	case "1":
		if hw == "1" {
			return "hardware"
		}
		if !set || hw == "0" {
			return "software"
		}
	case "0":
		if !set || hw == "0" {
			return "off"
		}
	}
	return "unknown"
}

// Only the rule-verified view may supply grant counts. Reusing an address
// never gives the replacement client its predecessor's grant details.
func authorization(out map[string]any, p profile, l link, h string, v view) string {
	if g, saved := p.Clients[h]; saved && g.Identity != l.Peers[h] {
		return "replaced"
	}
	grants, known := v.Clients[h]
	if !known {
		return "unknown"
	}
	paused := len(v.Suspended[h])
	out["grants"], out["paused"] = len(grants), paused
	if len(grants) > 0 {
		return "active"
	}
	if paused > 0 {
		return "paused"
	}
	return "none"
}

func diagnostics(ps profiles, d, h string, fw4 bool) map[string]any {
	p := ps[d]
	a := driver(p.Kind)
	out := map[string]any{"handshake": -1, "offload": "unknown", "exit": "unknown", "traffic": "unknown"}
	o := observe(ps, fw4)
	l := o.device(d, p)
	need(p.Server == l.Server && l.Peers[h] != "", "unknown peer")
	attempt(func() { out["handshake"] = a.handshake(d, l.Peers[h]) })
	out["dns"] = o.err == nil && attempt(func() { checkDNS(o.core.DNS) }) == nil
	out["verified"] = attempt(func() { o.sync(ps, "check", "", fw4) }) == nil
	auth := authorization(out, p, l, h, o.verified[d])
	out["authorization"] = auth
	err := attempt(func() {
		rows := sections("firewall", "")
		out["offload"] = offload(rows)
		isolatedZone(d, fw4, rows)
	})
	out["isolated"] = err == nil
	accessDetail(out, err)
	// An address alone is ambiguous when a peer changed or interfaces
	// overlap. Never attribute the previous client's live sockets.
	if auth != "replaced" && auth != "unknown" && err == nil {
		out["exit"], out["traffic"] = peerExit(h)
	}
	return out
}

// Each page is bound to the complete sorted grant list and the live peer
// identities. Never let a second read silently splice two generations.
func (u request) staleSummary(p profile, l link, gone []string, token string) map[string]any {
	i := u.Offset
	need(i == 0 || i > 0 && i < len(gone) && i%16 == 0 && u.Revision == token, "stale grant")
	peers := []map[string]string{}
	for _, h := range gone[i:min(i+16, len(gone))] {
		a, err := netip.ParseAddr(h)
		need(err == nil && a.Is4(), "invalid peer")
		reason := "missing"
		if l.Peers[h] != "" {
			reason = "replaced"
		}
		peers = append(peers, map[string]string{"peer": h, "label": label(p.Clients[h].Label), "reason": reason})
	}
	return map[string]any{"count": len(gone), "revision": token, "peers": peers, "offset": i}
}

func manage(ps profiles, fw4 bool) string {
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 1025))
	need(e == nil && len(raw) <= 1024, "request size")
	var u request
	need(json.Unmarshal(raw, &u) == nil, "request format")
	if u.Action == "list" {
		return encode(summary(ps))
	}
	d := iface(u.Device)
	pr := ps[d]
	switch u.Action {
	case "hosts":
		driver(pr.Kind)
		return encode(liveBindings(pr.LAN, nil))
	case "stale", "prune":
		l := observe(nil, fw4).device(d, pr)
		gone := staleGrants(pr, l)
		token := revision(d, pr, l)
		if u.Action == "stale" {
			return encode(u.staleSummary(pr, l, gone, token))
		}
		need(u.Confirm && u.Revision == token && u.Offset == 0 && len(gone) > 0, "stale grant")
		next := copyProfiles(ps)
		kept := map[string]grant{}
		for h, g := range pr.Clients {
			if l.Peers[h] == g.Identity {
				kept[h] = g
			}
		}
		pr.Clients = kept
		next[d] = pr
		if err := attempt(func() { syncEdit(next, "prune", d, fw4, l) }); err != nil {
			if attempt(func() { syncRules(ps, "restore", "", fw4) }) != nil {
				panic("recovery required")
			}
			panic(err)
		}
		return encode(map[string]any{"removed": len(gone)})
	case "diagnose":
		return encode(diagnostics(ps, d, u.Peer, fw4))
	case "preview":
		_, _, result := preview(ps, d, fw4)
		return encode(result)
	case "activate", "withdraw":
		need(u.Confirm && u.Revision != "", "confirmation required")
		next := copyProfiles(ps)
		action := "enable"
		var expected link
		if u.Action == "activate" {
			p, l, result := preview(ps, d, fw4)
			need(result["ready"] == true && u.Revision == result["revision"], "stale grant")
			next[d] = p
			expected = l
		} else {
			need(adapters[pr.Kind] != nil && u.Revision == sum(encode(pr)), "stale grant")
			need(attempt(func() { isolated(d, fw4) }) == nil, "unsafe withdrawal")
			delete(next, d)
			action = "disable"
		}
		const init = "/etc/init.d/homenet-access"
		if err := attempt(func() {
			// Arm the normal supervisor before the first live rule. It waits
			// for this command's lock and repairs an interrupted activation.
			if u.Action == "activate" && len(ps) == 0 {
				beginChange(false)
				run(init, "enable")
				run(init, "start")
			}
			if action == "enable" {
				syncEdit(next, action, d, fw4, expected)
			} else {
				syncRules(next, action, d, fw4)
			}
			if len(next) == 0 {
				run(init, "stop")
				run(init, "disable")
			} else if u.Action == "activate" && len(ps) > 0 {
				run(init, "enable")
				run(init, "start")
			}
		}); err != nil {
			// A failed service operation must not leave newly granted permissions.
			if attempt(func() {
				syncRules(ps, "restore", "", fw4)
				if len(ps) == 0 {
					if exists(active) {
						need(os.Remove(active) == nil, "policy rollback")
					}
				} else {
					save(active, encode(ps))
					run(init, "enable")
					run(init, "start")
				}
			}) != nil {
				panic("recovery required")
			}
			panic(err)
		}
		return encode(map[string]bool{"applied": true})
	}
	panic("invalid operation")
}
