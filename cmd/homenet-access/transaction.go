// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// A write-ahead intent is needed only for a confirmed change. Store no
// addresses, keys, raw preferences or login identifiers. Recovery is
// deliberately one-way: finish withdrawing, never publish from a log.
type operation struct {
	Node, From, To        string
	Enable, Edit, Managed bool
}

func (h host) begin(v view, enable bool) bool {
	p := operation{ownedName(v.id), v.path.from, v.path.to, enable, v.Change != "", enable || v.Guard == "armed" || v.Guard == "conflict"}
	b, err := json.Marshal(p)
	return err == nil && platform.WritePrivateFile(h.journal, b) == nil
}

func (h host) clear() bool {
	if platform.RemoveRegularFile(h.journal) != nil {
		return false
	}
	d, err := os.Open(filepath.Dir(h.journal))
	if err != nil {
		return false
	}
	defer d.Close()
	return d.Sync() == nil
}

func (h host) pending(v *view) *operation {
	exists, err := platform.RegularFileExists(h.journal)
	if err == nil && !exists {
		return nil
	}
	var p operation
	b, e := platform.ReadRegularFile(h.journal, 512)
	if err != nil || e != nil || json.Unmarshal(b, &p) != nil || v.Revision == "" || p.Node != ownedName(v.id) ||
		p.Enable && !p.Managed || p.Edit && (p.From != v.path.from || p.To != v.path.to || !zoneName.MatchString(p.From) || !zoneName.MatchString(p.To) || p.From == p.To) ||
		v.path.owned && !p.Edit || p.Managed && v.Guard != "armed" && v.Guard != "available" && v.Guard != "conflict" {
		v.Pending = "blocked"
		v.Revision = ""
		return nil
	}
	v.Pending = "withdraw"
	if p.Enable {
		v.Pending = "cancel"
	}
	v.Revision = fmt.Sprintf("%x", sha256.Sum256(append(b, v.Revision...)))
	return &p
}
func (h host) finish(p operation, dir string) bool {
	v := h.snapshot()
	if h.pending(&v) == nil {
		return false
	}
	if v.Advertised {
		if p.Managed && v.Guard == "available" || !h.advertise(false) {
			return false
		}
		v = h.snapshot()
		if h.pending(&v) == nil || v.Advertised {
			return false
		}
	}
	if p.Edit {
		if v.path.owned {
			if !h.forward(v.path, false, dir) {
				return false
			}
		} else if v.path.live {
			// The UCI delete may have committed just before power loss. Do not
			// mistake a new user-owned rule for one we should delete.
			if !h.clean() {
				return false
			}
			if _, ok := h.run("/etc/init.d/firewall", "reload"); !ok {
				return false
			}
		}
		v = h.snapshot()
		if h.pending(&v) == nil || v.Advertised || v.path.owned || v.path.live {
			return false
		}
	}
	if p.Managed && v.Guard != "available" && !h.setGuard(false) {
		return false
	}
	v = h.snapshot()
	return h.pending(&v) != nil && !v.Advertised && (!p.Managed || v.Guard == "available") && (!p.Edit || !v.path.owned && !v.path.live)
}

func (h host) managed(q request, dir string) (view, string) {
	v := h.snapshot()
	p := h.pending(&v)
	if q.Action == "status" || q.Action == "inspect" {
		v, _ = h.transition(request{Action: "status"}, dir, v)
		if v.Guard == "armed" {
			switch code := h.file(accessRAM + "/paused"); code {
			case "routing", "dns", "waiting", "error":
				v.Protected = code
			}
			if _, ok := h.run(bootService, "observed"); !ok {
				v.Protected = "error"
			}
		}
		if q.Action == "inspect" {
			h.readiness(&v)
		}
		return v, ""
	}
	if v.Pending != "" {
		if p == nil || q.Action != "finish_exit" || !q.Confirm || q.Revision != v.Revision {
			return view{}, "stale view"
		}
		ok := h.finish(*p, dir)
		v = h.snapshot()
		if ok && h.clear() {
			v.Result = "applied"
		} else {
			v.Result = "check"
			h.pending(&v)
		}
		return v, ""
	}
	result, err := h.transition(q, dir, v)
	if err == "" {
		if result.Result == "applied" || result.Result == "restored" {
			if h.clear() {
				return result, ""
			}
			result.Result = "check"
		}
		h.pending(&result)
	}
	return result, err
}

func (h host) readiness(v *view) {
	checks := map[string]string{}
	v.Checks = checks
	mark := func(key string, ok bool) {
		if ok {
			checks[key] = "ok"
		} else {
			checks[key] = "check"
		}
	}
	mark("service", v.Guard != "unsupported")
	mark("login", v.State == "running")
	if v.State != "running" {
		return
	}
	mark("startup", v.Advertised && v.Guard == "armed" || !v.Advertised && v.Guard == "available")
	mark("forward", v.Forward)
	mark("zone", v.path.from != "" && v.path.to != "" && !v.path.busy && (v.path.live || v.path.canAdd()))
	if v.Advertised {
		mark("approved", v.Approved)
	} else {
		checks["approved"] = "later"
	}
	if !h.memoryOK() {
		checks["memory"] = "check"
		return
	}
	if _, ok := h.run(bootService, "capable"); !ok || v.Protected == "error" {
		checks["startup"] = "check"
	}
	for _, k := range []string{"routing_ready", "dns_local"} {
		if !h.memoryOK() {
			checks["memory"] = "check"
			return
		}
		_, ok := h.run(bootService, k)
		mark(k, ok)
	}
	if h.memoryOK() {
		_, ok := h.counters()["magicsock_num_derp_conns"]
		mark("metrics", ok)
	}
}
