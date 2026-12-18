// SPDX-License-Identifier: GPL-3.0-or-later
// Optional HomeNet interface control. No daemon and no protocol credentials.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

var active = "/etc/homenet/access.json"
var ram = "/var/run/homenet-access"
var stamp = ram + "/signature"

func load(path string, to any) {
	b, e := platform.ReadRegularFile(path, 262144)
	need(e == nil && len(b) < 262144 && json.Unmarshal(b, to) == nil, "invalid access policy")
}
func save(path, data string) {
	need(platform.WritePrivateIfChanged(path, []byte(data)) == nil, "write failed")
}
func exists(path string) bool {
	v, e := platform.RegularFileExists(path)
	need(e == nil, "unsafe path")
	return v
}
func bind(dev, lan, file string) (profile, link) {
	l := observe(nil, false).device(dev, profile{Kind: defaultKind})
	need(len(l.Peers) > 0, "no active peers")
	p := profile{defaultKind, l.Server, iface(lan), map[string]grant{}}
	var acl map[string][]string
	load(file, &acl)
	need(acl != nil, "invalid grants")
	for host, nets := range acl {
		need(l.Peers[host] != "" && len(nets) <= 16, "unknown peer or too many grants")
		for _, n := range nets {
			network(n)
		}
		p.Clients[host] = grant{Identity: l.Peers[host], LAN: nets}
	}
	return p, l
}
func access(p profile, l link, strict bool) view {
	need(p.Server != "" && p.Server == l.Server, "interface changed")
	v := view{Labels: map[string]string{}, Gateway: l.Gateway, Clients: map[string][]string{}}
	for h, key := range l.Peers {
		v.Clients[h] = []string{}
		if g, ok := p.Clients[h]; ok && g.Identity == key {
			if g.Label != "" {
				v.Labels[h] = label(g.Label)
			}
			need(len(g.LAN) <= 16, "grant limit")
			for _, n := range g.LAN {
				network(n)
				v.Clients[h] = append(v.Clients[h], n)
			}
		}
	}
	if strict {
		for h, g := range p.Clients {
			need(l.Peers[h] != "" && g.Identity == l.Peers[h], "identity changed")
		}
	}
	return v
}
func attempt(fn func()) (err any) { defer func() { err = recover() }(); fn(); return nil }

// One observation per call. A subsequent commit or recovery always collects
// fresh state, including any changes since a preview.
type observation struct {
	core     core
	err      any
	links    map[string]link
	owners   map[string]string
	verified map[string]view // only after matching the live rule signature
}

func observe(ps profiles, fw4 bool) *observation {
	o := &observation{links: make(map[string]link)}
	if len(ps) > 0 {
		o.err = attempt(func() { o.core = inspect(fw4) })
	}
	return o
}

func (o *observation) device(dev string, pr profile) link {
	// The only shipping adapter already verifies ownership via wg show.
	// Multiple drivers require a unique claim, also on restore after hotplug.
	if len(adapters) > 1 {
		if o.owners == nil {
			o.owners = candidates()
		}
		need(pr.Kind != "" && o.owners[dev] == pr.Kind, "interface changed")
	}
	if l, ok := o.links[dev]; ok {
		return l
	}
	l := driver(pr.Kind).discover(iface(dev))
	l.validate()
	o.links[dev] = l
	return l
}

// During a reload there is no safe winner for a duplicate address or server.
// Reserve all identities from one observation before emitting any rule so
// that both links are isolated, independent of their names or map order.
func (o *observation) conflicts(ps profiles) map[string]any {
	if len(ps) < 2 || o.err != nil {
		return nil
	}
	faults := map[string]any{}
	used := map[string]string{}
	claim := func(key, dev string) {
		if prev := used[key]; prev != "" {
			faults[dev], faults[prev] = "interface overlap", "interface overlap"
			return
		}
		used[key] = dev
	}
	for dev, pr := range ps {
		if err := attempt(func() {
			l := o.device(dev, pr)
			claim(l.Gateway, dev)
			claim(l.Server, dev)
			for h := range l.Peers {
				claim(h, dev)
			}
		}); err != nil {
			faults[dev] = err
		}
	}
	return faults
}

func (o *observation) compile(ps profiles, strict bool) (plan, map[string]view, any) {
	p := plan{}
	views := map[string]view{}
	var fault any
	if len(ps) == 0 {
		return p, views, nil
	}
	c := o.core
	conflicts := o.conflicts(ps)
	directories := map[string]map[string]string{}
	for _, dev := range keys(ps) {
		iface(dev)
		pr := ps[dev]
		err := attempt(func() {
			if o.err != nil {
				panic(o.err)
			}
			if conflicts[dev] != nil {
				panic(conflicts[dev])
			}
			need(dev != iface(pr.LAN) && dev != c.Tun && pr.LAN != c.Tun && ps[pr.LAN].Kind == "", "interface conflict")
			l := o.device(dev, pr)
			v := access(pr, l, strict)
			if hasPins(pr) {
				if _, ok := directories[pr.LAN]; !ok {
					var pins map[string]string
					attempt(func() { pins = liveBindings(pr.LAN, savedPins(ps, pr.LAN)).Pins })
					directories[pr.LAN] = pins
				}
				filterBindings(&v, pr, l, directories[pr.LAN])
			}
			for _, h := range keys(l.Peers) {
				verifyRoute(dev, h, c)
			}
			p.attach(dev, pr.LAN, c, v, l.Outer)
			v.Device = dev
			v.Revision = revision(dev, pr, l)
			views[dev] = v
		})
		if err != nil {
			fault = err
			p.block(dev)
			views[dev] = view{Device: dev, Clients: map[string][]string{}}
		}
	}
	return p, views, fault
}
func barrier(ps profiles) {
	for _, chain := range []string{"input", "forward"} {
		path := "/usr/share/nftables.d/chain-pre/" + chain
		file := path + "/00-homenet-access.nft"
		const header = "# homenet-access v1\n"
		if exists(file) {
			b, e := os.ReadFile(file)
			need(e == nil && strings.HasPrefix(string(b), header), "foreign include")
		}
		if len(ps) == 0 {
			if exists(file) {
				need(os.Remove(file) == nil, "remove include")
			}
			continue
		}
		need(os.MkdirAll(path, 0755) == nil, "include directory")
		text := header
		for _, dev := range keys(ps) {
			text += "iifname " + encode(iface(dev)) + " drop comment \"hnaccess:boot\"\n"
			if chain == "forward" {
				text += "oifname " + encode(dev) + " drop comment \"hnaccess:boot\"\n"
			}
		}
		save(file, text)
	}
}

// The last fsynced access.json is authoritative, never a pending Web grant.
// Keep a small durable marker only at the first/last interface boundary:
// normal edits already have a boot policy and need only a RAM marker.
func dirty() bool { return exists(active+".pending") || exists(ram+"/pending") }

func unmark() {
	for _, path := range []string{ram + "/pending", active + ".pending"} {
		if exists(path) {
			need(os.Remove(path) == nil, "recovery required")
		}
	}
}

func beginChange(empty bool) {
	path := ram + "/pending"
	if empty || !exists(active) {
		path = active + ".pending"
	}
	save(path, "1\n")
	// Wake the already enrolled supervisor *before* changing rules. Its
	// restore command waits on our lock. A killed writer releases the lock,
	// so rollback need not wait for the next 90-second periodic check.
	if exists(ram + "/watching") {
		run("/etc/init.d/homenet-access", "reload")
	}
}

func syncEdit(ps profiles, action, dev string, fw4 bool, expected link) string {
	o := observe(ps, fw4)
	live := o.device(dev, ps[dev])
	need(revision(dev, ps[dev], expected) == revision(dev, ps[dev], live), "stale grant")
	return o.sync(ps, action, dev, fw4)
}

func syncRules(ps profiles, action, target string, fw4 bool) string {
	return observe(ps, fw4).sync(ps, action, target, fw4)
}

func (o *observation) sync(ps profiles, action, target string, fw4 bool) string {
	change := action == "enable" || action == "disable" || action == "purge" || action == "grant" || action == "prune"
	p, v, fault := o.compile(ps, action == "enable" || action == "plan")
	if fault != nil && action != "restore" && action != "disable" && !(action == "gateway" && o.err == nil) && !((action == "grant" || action == "prune") && v[target].Gateway != "") {
		panic(fault)
	}

	if action == "plan" {
		n := 0
		for _, rs := range p {
			n += len(rs)
		}
		return fmt.Sprintf("interfaces=%d rules=%d", len(ps), n)
	}
	if change {
		need(len(encode(ps)) < 262144, "policy too large")
		beginChange(len(ps) == 0)
	}
	s := readRules(fw4)
	sig := s.signature(p)
	fingerprint := func(h string) string { return sum(encode(ps) + encode(v) + h) }
	prev, _ := os.ReadFile(stamp)
	if sig == "" || fingerprint(sig) != string(prev) {
		need(change || action == "restore", "access not verified")
		// fw3 serializes one table at a time. A concurrent firewall
		// reload can replace a table after iptables-restore succeeds.
		// Retry from fresh snapshots, never reuse a stale deletion list.
		for n := 0; ; n++ {
			err := attempt(func() {
				if n > 0 {
					s = readRules(fw4)
				}
				s.replace(p, fw4)
				sig = readRules(fw4).signature(p)
				if sig != "" && !fw4 && action == "restore" {
					// A competing fw3 writer waiting for xtables can wake
					// one second later. Only settle after an actual repair.
					delay := 120 * time.Millisecond
					if n == 0 {
						delay = 1250 * time.Millisecond
					}
					time.Sleep(delay)
					need(readRules(false).signature(p) == sig, "concurrent firewall reload")
				}
				need(sig != "", "rule verification failed")
			})
			if err == nil {
				break
			}
			if fw4 || n >= 2 || action != "restore" {
				panic(err)
			}
			time.Sleep(80 * time.Millisecond)
		}
		save(stamp, fingerprint(sig))
	}
	if fw4 && (change || action == "restore") {
		barrier(ps)
	}
	if change {
		if len(ps) == 0 {
			if exists(active) {
				need(os.Remove(active) == nil, "remove policy")
				dir, err := os.Open(filepath.Dir(active))
				need(err == nil, "policy directory")
				err = dir.Sync()
				need(dir.Close() == nil && err == nil, "policy sync")
			}
			os.Remove(stamp)
		} else {
			save(active, encode(ps))
		}
	}
	if fault != nil && action == "restore" {
		save(ram+"/waiting", "dependencies")
		panic(fault)
	}
	if action == "restore" || change {
		if fault == nil {
			unmark()
			_ = os.Remove(ram + "/waiting")
		}
	}
	if action == "check" {
		o.verified = v
	}
	if action == "gateway" {
		if target != "" {
			need(v[target].Gateway != "", "not managed")
			return encode(v[target])
		}
		return encode(v)
	}
	return "OK"
}
func execute(a []string) string {
	need(len(a) > 0, "expected plan, enable, check, restore, gateway, disable or purge")
	need(platform.EnsurePrivateDir(ram) == nil, "runtime directory")
	lock, e := platform.TryLockFileNoFollow(ram + "/lock")
	for i := 0; e == platform.ErrLocked && i < 40; i++ {
		time.Sleep(50 * time.Millisecond)
		lock, e = platform.TryLockFileNoFollow(ram + "/lock")
	}
	need(e == nil, "access busy")
	defer lock.Close()
	ps := profiles{}
	if exists(active) {
		load(active, &ps)
		need(ps != nil && len(ps) <= 16, "invalid policy")
	}
	action := a[0]
	if dirty() && action != "restore" && action != "purge" {
		need(action == "enable" || action == "disable" || action == "grant", "recovery required")
		syncRules(ps, "restore", "", platform.LookPath("fw4") != "")
	}
	old := copyProfiles(ps)
	var expected link
	dev := ""
	if len(a) > 1 {
		dev = iface(a[1])
	}
	switch action {
	case "manage":
		need(len(a) == 1, "invalid operation")
		return manage(ps, platform.LookPath("fw4") != "")
	case "grant":
		need(len(a) == 1, "invalid grant")
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
		need(err == nil && len(raw) <= 4096, "invalid grant")
		var u update
		need(json.Unmarshal(raw, &u) == nil, "invalid grant")
		dev = iface(u.Device)
		pr := ps[dev]
		live := observe(nil, false).device(dev, pr)
		expected = live
		need(len(u.LAN) <= 16, "invalid grant")
		var pins map[string]string
		if len(u.Pins) > 0 || len(pr.Clients[u.Peer].Pins) > 0 && len(u.LAN) > 0 {
			wanted := map[string]bool{}
			for _, n := range u.LAN {
				wanted[n] = true
			}
			pins = liveBindings(pr.LAN, wanted).Pins
		}
		ps[dev] = pinUpdate(u, pr, live, pins)
	case "enable", "plan":
		need(len(a) == 4, "expected WG device, LAN device and explicit access JSON")
		driver(defaultKind).checkAttach(dev)
		ps[dev], expected = bind(dev, a[2], a[3])
		need(len(ps) <= 16, "interface limit")
	case "disable":
		need(len(a) == 2 && ps[dev].Kind != "", "unknown interface")
		delete(ps, dev)
	case "purge":
		need(len(a) == 1, "unexpected arguments")
		ps = profiles{}
	case "restore", "check", "gateway":
		need(len(a) == 1 || (action == "gateway" && len(a) == 2), "unexpected arguments")
		if len(ps) == 0 && !dirty() {
			need(action == "restore", "no active policy")
			return "inactive"
		}
	default:
		panic("invalid command")
	}
	fw4 := platform.LookPath("fw4") != ""
	var result string
	if err := attempt(func() {
		if action == "grant" || action == "enable" {
			result = syncEdit(ps, action, dev, fw4, expected)
		} else {
			result = syncRules(ps, action, dev, fw4)
		}
	}); err != nil {
		if action == "grant" || action == "enable" || action == "disable" || action == "purge" {
			// Restore from the last committed policy. Never read a Web draft.
			if e := attempt(func() { syncRules(old, "restore", "", fw4) }); e != nil {
				panic("recovery required")
			}
		}
		panic(err)
	}
	return result
}
func main() {
	defer func() {
		if e := recover(); e != nil {
			reason, ok := e.(string)
			if !ok {
				reason = "internal failure"
			}
			fmt.Fprintln(os.Stderr, "access:", reason)
			os.Exit(1)
		}
	}()
	fmt.Println(execute(os.Args[1:]))
}
