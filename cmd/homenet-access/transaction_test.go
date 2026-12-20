// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExitRecoveryJournal(t *testing.T) {
	for _, k := range []string{"before_guard", "guard", "firewall", "published", "withdrawn", "release", "release_again", "wrong_node", "foreign", "kept_user", "done", "corrupt"} {
		t.Run(k, func(t *testing.T) {
			f := fixture{}
			if k == "kept_user" {
				f.live = true
			}
			if k == "withdrawn" || strings.HasPrefix(k, "release") {
				f.armed = true
				f.live = true
				f.owned = true
				f.advertised = true
			}
			h := f.host(t)
			dir := "/test"
			h.journal = filepath.Join(t.TempDir(), "pending")
			status := func() view {
				v, e := h.handle(request{Action: "status"}, dir)
				if e != "" {
					t.Fatal(e)
				}
				return v
			}
			act := func(a string, v view) (view, string) {
				return h.handle(request{Action: a, Revision: v.Revision, Confirm: true}, dir)
			}
			v := status()
			switch k {
			case "done":
				v, e := act("enable_exit", v)
				if e != "" || v.Result != "applied" {
					t.Fatal(v, e)
				}
				v, e = act("disable_exit", v)
				if e != "" || v.Result != "applied" {
					t.Fatal(v, e)
				}
				if _, err := os.Stat(h.journal); !os.IsNotExist(err) {
					t.Fatal("journal remained")
				}
				return
			case "release", "release_again":
				f.releaseFail = true
				v, e := act("disable_exit", v)
				if e != "" || v.Result != "check" || v.Pending != "withdraw" || f.advertised {
					t.Fatal(v, e)
				}
				if k == "release_again" {
					v, e = act("finish_exit", v)
					if e != "" || v.Result != "check" || !f.armed {
						t.Fatal("second failure")
					}
				}
				f.releaseFail = false
			case "corrupt":
				if os.WriteFile(h.journal, []byte("{}"), 0600) != nil {
					t.Fatal("write")
				}
			default:
				if !h.begin(v, !v.Advertised) {
					t.Fatal("begin")
				}
				if k != "before_guard" {
					f.armed = true
				}
				if k == "firewall" || k == "published" || k == "withdrawn" || k == "wrong_node" {
					f.live = true
					f.owned = true
				}
				f.advertised = k == "published" || k == "kept_user"
				if k == "wrong_node" {
					f.changed = true
				}
				if k == "foreign" {
					f.shared = true
				}
			}
			v = status()
			b, _ := json.Marshal(v)
			if strings.Contains(string(b), "private-id") {
				t.Fatal("leaked")
			}
			if _, e := act("enable_exit", v); e == "" {
				t.Fatal("overwrote pending")
			}
			if k == "wrong_node" || k == "foreign" || k == "corrupt" {
				if v.Pending != "blocked" || v.Revision != "" || f.writes != 0 {
					t.Fatal(v, f.writes)
				}
				return
			}
			if v.Pending == "" {
				t.Fatal("missing intent")
			}
			v, e := act("finish_exit", v)
			if e != "" || v.Result != "applied" || f.owned || f.armed || f.advertised || f.live != (k == "kept_user") || status().Pending != "" {
				t.Fatal(k, e, v, f)
			}
		})
	}
}

func TestObserverRequiredBeforeAdvertisement(t *testing.T) {
	f := fixture{}
	h := f.host(t)
	h.journal = filepath.Join(t.TempDir(), "pending")
	base := h.run
	h.run = func(a ...string) (string, bool) {
		switch strings.Join(a, " ") {
		case bootService + " confirm_observer", bootService + " observed":
			return "", false
		case "tailscale set --advertise-exit-node=true":
			t.Fatal("advertised without an observer")
		}
		return base(a...)
	}
	v, err := h.handle(request{"enable_exit", h.snapshot().Revision, true}, "/test")
	if err != "" || v.Result != "restored" || f.armed || f.live || f.advertised {
		t.Fatal(v, err)
	}
	f.armed, f.live, f.advertised = true, true, true
	v, err = h.handle(request{Action: "status"}, "/test")
	if err != "" || v.Protected != "error" {
		t.Fatal("missing observer not reported")
	}
}

func TestFairMultiPhone(t *testing.T) {
	f := fixture{}
	h := f.host(t)
	h.file = func(p string) string {
		if p == "/proc/meminfo" {
			return "MemAvailable: 30000 kB"
		}
		return "boot"
	}
	var rows []string
	for i := 0; i < 6; i++ {
		id := string(rune('1' + i))
		rows = append(rows, `"`+id+`":{"OS":"android","Online":true,"Active":true,"RxBytes":4,"Relay":"test","TailscaleIPs":["100.67.1.`+id+`"]}`)
	}
	reads := 0
	h.run = func(a ...string) (string, bool) {
		if a[1] == "status" {
			return `{"BackendState":"Running","Self":{"ID":"local","Online":true,"ExitNodeOption":true},"Peer":{` + strings.Join(rows, ",") + `}}`, true
		}
		if a[1] == "debug" {
			reads++
			return motion, true
		}
		t.Fatal("unexpected traffic")
		return "", false
	}
	now, _ := time.Parse(time.RFC3339, "2026-12-19T12:00:04Z")
	var book roster
	for i := 0; i < 7; i++ {
		reads = 0
		p, at := h.scanMobile(now, nil, &book)
		if reads != 4 {
			t.Fatal("read limit")
		}
		if p.Token != "" {
			book.remember(p, at)
		}
	}
	if len(book.Seen) != 6 {
		t.Fatal("starvation", len(book.Seen))
	}
	if p, _ := h.scanMobile(now, nil, &book); p.Token != "" {
		t.Fatal("duplicate")
	}
}

// A pre-existing manual IPv4 forwarding must survive an interrupted
// publication when the only change was adding the IPv6 forwarding.
func TestSplitJournalKeepsManualForwarding(t *testing.T) {
	for _, mode := range []string{"normal", "cancel", "changed", "dns"} {
		t.Run(mode, func(t *testing.T) {
			f := fixture{noDNS: mode == "dns"}
			h := f.host(t)
			h.journal = filepath.Join(t.TempDir(), "intent")
			run := h.run
			v6, staged := false, false
			zone := "six"
			v6name := section + "_6"
			count := 0
			h.run = func(a ...string) (string, bool) {
				cmd := strings.Join(a, " ")
				switch cmd {
				case "ubus call network.interface dump":
					x, _ := run(a...)
					return strings.Replace(x, `"mask":0}`, `"mask":0},{"target":"::","mask":0}`, 1), true
				case "uci -q show firewall", "uci -t /test -q show firewall":
					x, _ := run(a...)
					x += "firewall.six=zone\nfirewall.six.name='" + zone + "'\nfirewall.six.family='ipv6'\nfirewall.six.network='work'\nfirewall.user=forwarding\nfirewall.user.src='remote'\nfirewall.user.dest='office'\n"
					if v6 {
						x += v6name + "=forwarding\n" + v6name + ".src='remote'\n" + v6name + ".dest='six'\n"
					}
					return x, true
				case "nft list chain inet fw4 accept_to_office":
					return "", false
				case "nft list chain inet fw4 forward_remote":
					x := "jump accept_to_office"
					if v6 {
						x += "\nmeta nfproto ipv6 jump accept_to_six"
					}
					return x, true
				case "uci -t /test set " + v6name + "=forwarding":
					staged = true
				case "uci -t /test set " + v6name + ".src=remote", "uci -t /test set " + v6name + ".dest=six":
				case "uci -t /test delete " + v6name:
					staged = false
				case "uci -t /test commit firewall":
					v6 = staged
					count++
				case "/etc/init.d/firewall reload":
				default:
					return run(a...)
				}
				return "", true
			}
			act := func(action string, v view) view {
				x, e := h.handle(request{Action: action, Revision: v.Revision, Confirm: true}, "/test")
				if e != "" {
					t.Fatal(action, e)
				}
				return x
			}
			v := act("status", view{})
			if !v.Split || v.Edits != 1 || v.Change != "add" || v.path.need != 2 {
				t.Fatal(v)
			}
			switch mode {
			case "normal", "dns":
				v = act("enable_exit", v)
				if mode == "normal" {
					if v.Result != "applied" || v.path.ours != 2 || !v.path.live {
						t.Fatal(v)
					}
					v = act("disable_exit", v)
					if v.Result != "applied" {
						t.Fatal(v)
					}
				} else if v.Result != "restored" {
					t.Fatal(v)
				}
			default:
				if !h.begin(v, true) {
					t.Fatal("journal")
				}
				f.armed = true
				v6 = true
				staged = true
				if mode == "changed" {
					zone = "foreign"
				}
				v = act("status", view{})
				if mode == "changed" {
					if v.Pending != "blocked" || !v6 || count != 0 {
						t.Fatal(v)
					}
					return
				}
				if v.Pending != "cancel" {
					t.Fatal(v)
				}
				v = act("finish_exit", v)
				if v.Result != "applied" {
					t.Fatal(v)
				}
			}
			if v6 || f.armed || f.advertised || v.path.present != 1 || count == 0 {
				t.Fatal(v)
			}
		})
	}
}

func TestHeldExitAndExternalOwner(t *testing.T) {
	f := fixture{live: true, advertised: true}
	h := f.host(t)
	h.journal = filepath.Join(t.TempDir(), "pending")
	h.file = func(path string) string {
		if path == accessRAM+"/hold-6" {
			return "tailscale0"
		}
		return "1"
	}
	v, reason := h.handle(request{Action: "status"}, "/test")
	if reason != "" || !v.Capture || !v.External || v.Protected != "" {
		t.Fatal("system published exit misreported", v, reason)
	}
	stale := v.Revision
	f.armed = true
	v, reason = h.handle(request{Action: "status"}, "/test")
	if reason != "" || v.External || v.Protected != "waiting" {
		t.Fatal("held exit was not reported", v, reason)
	}
	if _, err := h.handle(request{"disable_exit", stale, true}, "/test"); err != "stale view" || !f.advertised || !f.armed {
		t.Fatal("ownership change did not invalidate confirmation", err)
	}
}
