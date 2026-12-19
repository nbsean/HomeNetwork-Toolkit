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
