// SPDX-License-Identifier: GPL-3.0-or-later
// Optional Tailscale exit node management. Go runs only on demand.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

type request struct {
	Action   string `json:"action"`
	Revision string `json:"revision"`
	Confirm  bool   `json:"confirm"`
}
type view struct {
	Capture    bool              `json:"exit_capture,omitempty"`
	Exits      *exitSample       `json:"exits,omitempty"`
	Pending    string            `json:"pending,omitempty"`
	Protected  string            `json:"protection,omitempty"`
	Checks     map[string]string `json:"checks,omitempty"`
	active     int
	id         string
	Clients    []client `json:"clients,omitempty"`
	Quality    *quality `json:"quality,omitempty"`
	Recovery   string   `json:"recovery,omitempty"`
	Incident   *event   `json:"incident,omitempty"`
	Roam       *event   `json:"roam,omitempty"`
	Guard      string   `json:"guard,omitempty"`
	State      string   `json:"state"`
	Reason     string   `json:"reason,omitempty"`
	Advertised bool     `json:"advertised"`
	Approved   bool     `json:"approved"`
	Forward    bool     `json:"forward"`
	Change     string   `json:"change,omitempty"`
	Split      bool     `json:"split,omitempty"`
	Edits      int      `json:"edits,omitempty"`
	External   bool     `json:"external,omitempty"`
	path       route
	Online     int    `json:"online"`
	Direct     int    `json:"direct"`
	Relay      int    `json:"relay"`
	Revision   string `json:"revision,omitempty"`
	Result     string `json:"result,omitempty"`
}

// Only decode fields needed locally. Never send peer details, preferences,
// addresses, account identifiers or tool output to the browser.
type status struct {
	BackendState string
	TailscaleIPs []string
	Self         *struct {
		ID             string
		Relay          string
		Online         bool
		ExitNodeOption bool
	}
	Peer map[string]peer
}
type peer struct {
	Online, Active            bool
	CurAddr, Relay, PeerRelay string
	OS                        string
	TailscaleIPs              []string
	RxBytes, TxBytes          uint64
}
type preferences struct {
	AdvertiseRoutes        []string
	ExitNodeID, ExitNodeIP string
}
type host struct {
	flows       func([]client) stalled
	forwardOnly bool
	journal     string
	run         func(...string) (string, bool)
	file        func(string) string
	connections func(string, string) []byte
}

const bootService = "/etc/init.d/homenet-access"

func (h host) guard() string {
	g, ok := h.run(bootService, "guard_state")
	if ok && (g == "armed" || g == "available" || g == "conflict") {
		return g
	}
	return "unsupported"
}

func (h host) setGuard(on bool) bool {
	action, want := "release", "available"
	if on {
		action, want = "arm", "armed"
	}
	_, ok := h.run(bootService, action)
	return ok && h.guard() == want
}

func local() host {
	return host{
		flows:   handshakes,
		journal: "/etc/homenet/ts-exit-pending",
		connections: func(port, secret string) []byte {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			b, _, code, err := platform.ExecRunner{}.Run(ctx, "curl", []string{
				"-q", "-fsS", "--noproxy", "*", "--max-time", "2", "--max-filesize", "524288", "-H", "@-",
				"http://127.0.0.1:" + port + "/connections",
			}, []byte("Authorization: Bearer "+secret+"\n"))
			if err != nil || code != 0 || len(b) > 524288 {
				return nil
			}
			return b
		},

		file: func(path string) string { b, _ := os.ReadFile(path); return strings.TrimSpace(string(b)) },
		run: func(args ...string) (string, bool) {
			limit := 5 * time.Second
			// A reload also runs firewall includes (notably OpenClash).
			// Leave time for a second reload on rollback within the 45s RPC.
			if len(args) == 2 && args[0] == "/etc/init.d/firewall" && args[1] == "reload" {
				limit = 15 * time.Second
			} else if len(args) == 2 && args[0] == bootService && args[1] == "verify" {
				limit = 8 * time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			b, stderr, rc, e := platform.ExecRunner{}.Run(ctx, args[0], args[1:], nil)
			if len(args) > 1 && args[0] == "tailscale" && args[1] == "ping" && rc != 0 &&
				(bytes.Contains(stderr, []byte("timed out")) || bytes.Contains(stderr, []byte("timeout waiting"))) {
				return "timeout", false
			}
			return strings.TrimSpace(string(b)), e == nil && rc == 0
		},
	}
}

func (h host) clean() bool {
	for _, pkg := range []string{"network", "firewall"} {
		if out, ok := h.run("uci", "-q", "changes", pkg); !ok || out != "" {
			return false
		}
	}
	return true
}

func (h host) snapshot() view {
	v := view{State: "unknown", Guard: h.guard(), Capture: true}
	raw, ok := h.run("tailscale", "status", "--json")
	var st status
	if !ok || json.Unmarshal([]byte(raw), &st) != nil {
		if v.Guard == "armed" {
			v.State = "waiting"
		}
		return v
	}
	switch st.BackendState {
	case "NeedsLogin", "NeedsMachineAuth":
		v.State = "login"
		return v
	case "Stopped", "Starting":
		v.State = "stopped"
		return v
	case "Running":
	default:
		return v
	}
	if st.Self == nil || st.Self.ID == "" {
		return v
	}
	for _, p := range st.Peer {
		if !p.Online {
			continue
		}
		v.Online++
		if !p.Active {
			continue
		}
		v.active++
		if _, e := netip.ParseAddrPort(p.CurAddr); e == nil && p.PeerRelay == "" {
			v.Direct++
		} else if p.PeerRelay != "" || p.Relay != "" {
			v.Relay++
		}
	}
	v.id = st.Self.ID
	v.Clients = clients(st, h.file("/proc/sys/kernel/random/boot_id"))
	v.Approved = st.Self.ExitNodeOption
	raw, ok = h.run("tailscale", "debug", "prefs")
	var pref preferences
	if !ok || json.Unmarshal([]byte(raw), &pref) != nil || !strings.Contains(raw, `"AdvertiseRoutes"`) {
		return v
	}
	var v4, v6 bool
	for _, r := range pref.AdvertiseRoutes {
		v4 = v4 || r == "0.0.0.0/0"
		v6 = v6 || r == "::/0"
	}
	v.Advertised = v4 && v6
	v.External = v.Advertised && (v.Guard == "available" || v.Guard == "unsupported")
	v.State = "running"
	if !st.Self.Online {
		v.State = "offline"
		return v
	}
	v.Forward = h.forwarding()
	if v4 != v6 {
		v.Reason = "partial"
		return v
	}
	v.path = h.inspect(st.TailscaleIPs, st.Self.ID)
	v.Split = v.path.second != ""
	if !h.clean() {
		v.Reason = "config"
		return v
	}
	switch {
	case v.path.busy:
		v.Reason = "config"
		return v
	case v.Advertised && v.path.owned:
		v.Change = "remove"
		v.Edits = 1
		if v.path.ours == 3 {
			v.Edits = 2
		}
	case !v.Advertised && v.path.canAdd():
		v.Change = "add"
		v.Edits = 1
		if v.path.need == 3 {
			v.Edits = 2
		}
	}
	switch {
	case !v.Advertised && (pref.ExitNodeID != "" || pref.ExitNodeIP != ""):
		v.Reason = "conflict"
	case !v.Forward:
		v.Reason = "forward"
	case !v.path.live && v.Change != "add":
		v.Reason = "firewall"
	case !v.Advertised && v.Guard != "available" || v.Advertised && v.Guard != "armed":
		v.Reason = "guard"
	}
	// A peer changing network does not invalidate the user's confirmation.
	// Changes to the local identity, routes or forwarding plan do.
	// The installer compares the revision across upgrades. For a live,
	// single-zone advertisement, live and Change already encode both
	// presence and ownership. Preserve the v4.14 representation there.
	fields := []any{st.Self.ID, pref, v.path.from, v.path.to, v.path.live, v.Change, v.Forward, v.Reason, v.Guard}
	if v.Split || !v.Advertised || !v.path.live || v.Reason != "" {
		fields = append(fields, v.path.second, v.path.present, v.path.ours, v.path.need)
	}
	b, _ := json.Marshal(fields)
	v.Revision = fmt.Sprintf("%x", sha256.Sum256(b))
	return v
}

func (h host) forwarding() bool {
	return h.file("/proc/sys/net/ipv4/ip_forward") == "1" && h.file("/proc/sys/net/ipv6/conf/all/forwarding") == "1"
}

func (h host) advertise(on bool) bool {
	_, ok := h.run("tailscale", "set", fmt.Sprintf("--advertise-exit-node=%t", on))
	return ok
}

func (h host) handle(q request, dir string) (view, string) {
	if h.journal != "" {
		return h.managed(q, dir)
	}
	return h.transition(q, dir, h.snapshot())
}

func (h host) transition(q request, dir string, v view) (view, string) {
	if q.Action == "diagnose" {
		return h.diagnose(q)
	}
	if q.Action == "status" {
		if v.Guard == "armed" && v.Advertised {
			history := readHistory()
			v.Recovery, v.Incident, v.Roam = history.Last, history.Incident, history.Roam
		}
		return v, ""
	}
	if !q.Confirm || q.Revision == "" || (q.Action != "enable_exit" && q.Action != "disable_exit") {
		return view{}, "invalid request"
	}
	if v.Revision != q.Revision {
		return view{}, "stale view"
	}
	on := q.Action == "enable_exit"
	if v.Advertised == on || on && v.Reason != "" {
		return view{}, "not ready"
	}
	if h.journal != "" && !h.begin(v, on) {
		return view{}, "journal"
	}
	// Only edit the forwardings included in this preview. Never
	// select an upstream exit, change login state or advertise subnets.
	ok := true
	changed := v.Change != ""
	managed := v.Guard == "armed" || v.Guard == "conflict"
	if on {
		ok = h.setGuard(true)
	}
	if ok && on && changed {
		ok = h.forward(v.path, true, dir)
	}
	if ok && on {
		_, ok = h.run(bootService, "verify")
	}
	if ok && on {
		_, ok = h.run(bootService, "start", "observe")
		if ok {
			_, ok = h.run(bootService, "confirm_observer")
		}
	}
	sent := ok
	if sent {
		ok = h.advertise(on)
	}
	if ok && !on && changed {
		ok = h.forward(v.path, false, dir)
	}
	if ok {
		after := h.snapshot()
		if after.id == v.id && after.Revision != "" && after.Advertised == on && (!on || after.Reason == "") && (!changed || on && after.path.ours == v.path.need || !on && after.path.ours == 0 && after.path.present&v.path.ours == 0) {
			if !on && managed {
				// Never restore automatic startup before the exit is withdrawn.
				if !h.setGuard(false) {
					after.Result = "check"
					return after, ""
				}
				after = h.snapshot()
				if after.id != v.id || after.Advertised || after.Guard != "available" {
					after.Result = "check"
					return after, ""
				}
			}
			after.Result = "applied"
			return after, ""
		}
	}
	current := h.snapshot()
	if current.id != v.id {
		return view{State: "unknown", Result: "check"}, ""
	}
	restored := true
	if on && sent {
		restored = h.advertise(false)
	}
	if changed && (current.path.from != v.path.from || current.path.to != v.path.to || current.path.second != v.path.second || current.path.busy) {
		restored = false
	} else if changed && current.path.ours != v.path.ours {
		if on {
			restored = current.path.ours == v.path.need && h.forward(current.path, false, dir) && restored
		} else {
			restore := v.path
			restore.need = v.path.ours
			restored = h.forward(restore, true, dir) && restored
		}
	}
	if on && restored && (current.Guard == "armed" || current.Guard == "conflict") && v.Guard == "available" {
		restored = h.setGuard(false)
	}
	if !on && restored && sent && (!managed || h.guard() == "armed") {
		restored = h.advertise(true)
	}
	after := h.snapshot()
	after.Result = "check"
	if restored && after.Revision == v.Revision {
		after.Result = "restored"
	}
	return after, ""
}

func execute() (view, string) {
	if len(os.Args) != 2 || os.Args[1] != "manage" {
		return view{}, "invalid request"
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, 1025))
	var q request
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e != nil || len(b) > 1024 || d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF {
		return view{}, "invalid request"
	}
	const ram = accessRAM
	if platform.EnsurePrivateDir(ram) != nil {
		return view{}, "runtime directory"
	}
	// Manual inspection never changes routes. Don't hold the management
	// lock for a sequence of network probes or starve recovery.
	if q.Action == "diagnose" || q.Action == "exits" {
		d, err := platform.TryLockFileNoFollow(ram + "/diagnose.lock")
		if err != nil {
			return view{}, "busy"
		}
		defer d.Close()
		if q.Action == "exits" {
			return local().exits(q)
		}
		return local().diagnose(q)
	}
	lock, e := platform.TryLockFileNoFollow(ram + "/lock")
	if e != nil {
		return view{}, "busy"
	}
	defer lock.Close()
	dir, e := os.MkdirTemp(ram, "uci-")
	if e != nil {
		return view{}, "runtime directory"
	}
	defer os.RemoveAll(dir)
	v, reason := local().handle(q, dir)
	if reason == "" && v.Result == "applied" {
		// Do not carry a volatile result into another publication.
		_ = os.Remove(accessRAM + "/last")
		_ = os.Remove(accessRAM + "/mobile")
	}
	return v, reason
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "roam" {
		observeRoam(local())
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "recover" {
		if !recoverTraffic(local()) {
			os.Exit(1)
		}
		return
	}
	v, reason := execute()
	if reason != "" {
		fmt.Fprintln(os.Stderr, "access:", reason)
		os.Exit(1)
	}
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}
