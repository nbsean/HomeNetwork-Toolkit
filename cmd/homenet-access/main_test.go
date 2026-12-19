// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"strings"
	"testing"
)

var section = "firewall." + ownedName("private-id")

type fixture struct {
	armed, noDNS, noGuard, noDaemon, armFail, releaseFail                              bool
	live, owned, advertised, approved, shared, fail, changed, legacy, staged, removing bool
	invalid, extra, pending                                                            string
	writes                                                                             int
}

func (f *fixture) host(t *testing.T) host {
	return host{file: func(string) string { return "1" }, run: func(a ...string) (string, bool) {
		s := strings.Join(a, " ")
		switch s {
		case bootService + " guard_state":
			if f.noGuard {
				return "", false
			}
			if f.armed {
				return "armed", true
			}
			return "available", true
		case bootService + " arm":
			if f.armFail {
				return "", false
			}
			f.armed = true
		case bootService + " release":
			if f.advertised {
				t.Fatal("unprotected exit")
			}
			if f.releaseFail {
				return "", false
			}
			f.armed = false
		case bootService + " verify":
			return "", !f.noDNS
		case bootService + " observed":
			return "", f.armed
		case bootService + " start observe", bootService + " confirm_observer":
			if !f.armed || f.advertised {
				t.Fatal("guard must start before advertisement")
			}
			return "", true
		case "tailscale status --json":
			if f.noDaemon {
				return "", false
			}
			if f.invalid != "" {
				return f.invalid, true
			}
			id := "private-id"
			if f.changed {
				id = "other-id"
			}
			return `{"BackendState":"Running","TailscaleIPs":["100.75.2.7"],"Self":{"Online":true,"ID":"` + id + `","ExitNodeOption":` + flag(f.approved) + `},"Peer":{"key1":{"Active":true,"Online":true,"CurAddr":"[2001:db8::1]:56789","Relay":"hkg"},"key2":{"Online":true,"Active":true,"Relay":"hkg"},"key3":{"Online":true,"Relay":"hkg"}}}`, true
		case "tailscale debug prefs":
			if f.extra != "" {
				return f.extra, true
			}
			if f.advertised {
				return `{"AdvertiseRoutes":["::/0","0.0.0.0/0","10.0.0.0/24"]}`, true
			}
			return `{"AdvertiseRoutes":["10.0.0.0/24"]}`, true
		case "ip -o -4 addr show":
			return "9: tunDemo inet 100.75.2.7/32 scope global tunDemo", true
		case "ubus call network.interface dump":
			return `{"interface":[{"interface":"work","up":true,"l3_device":"dial0","route":[{"target":"0.0.0.0","mask":0}]}]}`, true
		case "uci -q changes network", "uci -q changes firewall":
			return f.pending, true
		case "uci -q show firewall", "uci -t /test -q show firewall":
			x := "firewall.@zone[2]=zone\nfirewall.@zone[2].name='office'\nfirewall.@zone[2].network='work'\nfirewall.custom=zone\nfirewall.custom.name='remote'\nfirewall.custom.device='tunDemo'\n"
			if f.shared {
				x += "firewall.custom.network='lan'\n"
			}
			if f.owned {
				x += section + "=forwarding\n" + section + ".src='remote'\n" + section + ".dest='office'\n"
			}
			return x, true
		case "nft list chain inet fw4 forward_remote":
			if f.legacy {
				return "", false
			}
			if f.live {
				return "jump accept_to_office comment \"forward\"", true
			}
			return "jump accept_to_office2", true
		case "iptables -t filter -S zone_remote_forward", "ip6tables -t filter -S zone_remote_forward":
			if f.live {
				return "-A zone_remote_forward -j zone_office_dest_ACCEPT", true
			}
			return "", true
		case "uci -t /test set " + section + "=forwarding":
			f.staged = true
		case "uci -t /test set " + section + ".src=remote", "uci -t /test set " + section + ".dest=office":
		case "uci -t /test commit firewall":
			if f.staged {
				f.owned = true
				f.staged = false
			}
			if f.removing {
				f.owned = false
				f.removing = false
			}
		case "uci -t /test delete " + section:
			f.removing = true
		case "/etc/init.d/firewall reload":
			f.live = f.owned
		case "tailscale set --advertise-exit-node=true":
			if !f.armed || f.noDNS {
				t.Fatal("premature advertisement")
			}
			if f.fail {
				return "", false
			}
			f.advertised = true
		case "tailscale set --advertise-exit-node=false":
			f.advertised = false
		default:
			t.Fatal("unexpected call", s)
		}
		f.writes++
		return "", true
	}}
}

func TestBootProtection(t *testing.T) {
	for _, f := range []fixture{{noDNS: true}, {armFail: true}, {fail: true}, {noGuard: true}} {
		h := f.host(t)
		v := h.snapshot()
		after, err := h.handle(request{"enable_exit", v.Revision, true}, "/test")
		if f.armed || f.owned || f.live || f.advertised || err == "" && after.Result != "restored" {
			t.Fatal(v, after, err)
		}
	}
	f := fixture{armed: true, noDaemon: true}
	h := f.host(t)
	if h.snapshot().State != "waiting" || f.writes != 0 {
		t.Fatal("startup must not change settings")
	}
	f.noDaemon = false
	f.advertised, f.owned, f.live, f.releaseFail = true, true, true, true
	v, err := h.handle(request{"disable_exit", h.snapshot().Revision, true}, "/test")
	if err != "" || v.Result != "check" || !f.armed || f.advertised || f.owned {
		t.Fatal("startup restore failure", v, err)
	}
}

func TestOldUCIPrivateCommit(t *testing.T) {
	for _, fail := range []bool{false, true} {
		f := fixture{legacy: true, fail: fail}
		h := f.host(t)
		base := h.run
		dir := t.TempDir()
		used := map[string]bool{}
		h.run = func(a ...string) (string, bool) {
			if a[0] == "uci" && a[1] == "-t" {
				return "", true // old CLI ignores this flag and prints help on stderr
			}
			if a[0] == "uci" && (a[1] == "-P" || a[1] == "-p") {
				if a[2] == dir || !strings.HasPrefix(a[2], dir) || used[a[2]] || (a[1] == "-p") != (a[3] == "commit") {
					t.Fatal("unsafe staging", a)
				}
				if a[3] == "commit" {
					used[a[2]] = true
				}
				a[1], a[2] = "-t", "/test"
			}
			return base(a...)
		}
		v, err := h.handle(request{"enable_exit", h.snapshot().Revision, true}, dir)
		if err != "" || fail && v.Result != "restored" || !fail && v.Result != "applied" {
			t.Fatal(v, err)
		}
		if !fail {
			v, err = h.handle(request{"disable_exit", v.Revision, true}, dir)
		}
		if err != "" || len(used) != 2 || f.owned || f.live || f.advertised {
			t.Fatal(v, err)
		}
	}
}
func flag(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
func TestExitLifecycle(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, existing := range []bool{false, true} {
			f := fixture{live: existing, legacy: legacy}
			h := f.host(t)
			v := h.snapshot()
			raw, _ := json.Marshal(v)
			if strings.Contains(string(raw), "private-id") || strings.Contains(string(raw), "2001:") || strings.Contains(string(raw), "100.75") || v.Direct != 1 || v.Relay != 1 || v.Online != 3 || v.Reason != "" || v.Revision == "" || f.writes != 0 {
				t.Fatal(v)
			}
			v, e := h.handle(request{"enable_exit", v.Revision, true}, "/test")
			if e != "" || v.Result != "applied" || !v.Advertised || v.Approved || f.owned == existing || !f.armed {
				t.Fatal(e, v)
			}
			f.approved = true
			if !h.snapshot().Approved {
				t.Fatal("approval not detected")
			}
			v, e = h.handle(request{"disable_exit", v.Revision, true}, "/test")
			if e != "" || v.Result != "applied" || v.Advertised || f.live != existing || f.owned || f.armed {
				t.Fatal(e, v)
			}
		}
	}
}
func TestRefuseAndRollback(t *testing.T) {
	for _, f := range []fixture{{shared: true}, {pending: "draft"}, {invalid: "{}"}, {invalid: `{"BackendState":"NeedsLogin"}`}, {extra: `{"AdvertiseRoutes":["::/0"]}`}, {extra: `{"ExitNodeID":"selected","AdvertiseRoutes":null}`}} {
		h := f.host(t)
		v := h.snapshot()
		if _, e := h.handle(request{"enable_exit", v.Revision, true}, "/test"); e == "" || f.writes > 0 {
			t.Fatal("unsafe enable", v)
		}
	}
	f := fixture{fail: true}
	h := f.host(t)
	rev := h.snapshot().Revision
	if _, e := h.handle(request{"enable_exit", rev, false}, "/test"); e == "" || f.writes > 0 {
		t.Fatal("missing consent")
	}
	f.changed = true
	if _, e := h.handle(request{"enable_exit", rev, true}, "/test"); e != "stale view" || f.writes > 0 {
		t.Fatal("stale", e)
	}
	f.changed = false
	v, e := h.handle(request{"enable_exit", rev, true}, "/test")
	if e != "" || v.Result != "restored" || f.live || f.owned || f.advertised {
		t.Fatal(e, v)
	}
}
