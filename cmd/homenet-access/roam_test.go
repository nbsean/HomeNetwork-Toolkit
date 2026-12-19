// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const motion = `[{"When":"2026-12-19T12:00:01Z","What":"updateFromNode-new-Endpoints","To":["192.0.2.6:6111"]},{"When":"2026-12-19T12:00:01.01Z","What":"deleteEndpointLocked-updateFromNode","From":"192.0.2.5:4333"}]`

func TestMobileMixedSources(t *testing.T) {
	// Anonymized ordering and gaps from an Android mobile/Wi-Fi round trip.
	events := `[
		{"When":"2026-12-19T12:00:00Z","What":"deleteEndpointLocked-handleCallMeMaybe","From":"100.70.0.2:4000"},
		{"When":"2026-12-19T12:00:03Z","What":"handleCallMeMaybe-new-endpoints","To":["192.0.2.2:2000","192.168.1.3:2000"]},
		{"When":"2026-12-19T12:00:50Z","What":"updateFromNode-new-Endpoints","To":["192.0.2.4:4000","100.70.0.2:4000"]},
		{"When":"2026-12-19T12:01:06Z","What":"deleteEndpointLocked-handleCallMeMaybe","From":"192.168.1.3:2000"}]`
	start, _ := time.Parse(time.RFC3339, "2026-12-19T12:00:00Z")
	for _, s := range []time.Duration{3, 66} {
		at := start.Add(s * time.Second)
		if got := moved(events, at.Add(time.Second)); !got.Equal(at) {
			t.Fatalf("missed transition at %v: %v", at, got)
		}
	}
	for _, v := range []string{
		strings.ReplaceAll(events, "192.168.1.3", "100.70.0.2"),
		strings.ReplaceAll(events, "192.168.1.3", "192.0.2.3"),
		strings.ReplaceAll(events, "deleteEndpointLocked-handleCallMeMaybe", "deleteEndpointLocked-sendPingsLocked"),
	} {
		if !moved(v, start.Add(7*time.Second)).IsZero() || !moved(v, start.Add(70*time.Second)).IsZero() {
			t.Fatal("port, public address or expiry noise triggered discovery")
		}
	}
	if !moved(strings.Replace(events, "01:06Z", "01:11Z", 1), start.Add(75*time.Second)).IsZero() {
		t.Fatal("unrelated events paired")
	}
}

func TestRoamSignal(t *testing.T) {
	now, _ := time.Parse(time.RFC3339, "2026-12-19T12:00:07Z")
	if moved(motion, now).IsZero() {
		t.Fatal("missed replacement")
	}
	for _, s := range []string{"", "{}", strings.Replace(motion, ".6:", ".5:", 1), strings.Replace(motion, "updateFromNode-new-Endpoints", "heartbeat", 1), strings.Replace(motion, "deleteEndpointLocked-updateFromNode", "other", 1), strings.ReplaceAll(motion, "12:00:01", "11:55:01")} {
		if !moved(s, now).IsZero() {
			t.Fatal("unexpected move")
		}
	}
	f := fixture{armed: true, approved: true, advertised: true, live: true}
	h := f.host(t)
	base := h.run
	source := motion
	discover, verify := 0, 0
	h.file = func(s string) string {
		if s == "/proc/meminfo" {
			return "MemAvailable: 30000 kB"
		}
		return "1"
	}
	h.run = func(a ...string) (string, bool) {
		switch strings.Join(a, " ") {
		case "tailscale status --json":
			return `{"BackendState":"Running","TailscaleIPs":["100.75.2.7"],"Self":{"ID":"private-id","Online":true,"ExitNodeOption":true,"Relay":"test"},"Peer":{"a":{"OS":"android","Active":true,"Online":true,"Relay":"test","TailscaleIPs":["100.77.2.3"],"RxBytes":4}}}`, true
		case "tailscale debug peer-endpoint-changes 100.77.2.3":
			return source, true
		case "tailscale ping --until-direct=false --c=1 --timeout=2s 100.77.2.3":
			discover++
			return "pong from mobile via 192.0.2.6 in 15ms", true
		case "tailscale ping --tsmp --c=1 --timeout=2s 100.77.2.3":
			verify++
			return "pong from mobile in 370ms", true
		case "tailscale debug metrics":
			return "", false
		}
		return base(a...)
	}
	p, when := h.mobileChange(now, nil)
	if p.addr == "" || when.IsZero() {
		t.Fatal("no mobile change")
	}
	e := h.follow(p, when, func(time.Duration) {})
	if e.Result != "unconfirmed" || e.Action != "discover" || discover != 1 || verify != 1 || f.writes != 0 {
		t.Fatal("unproven direct", e)
	}
	if c, _ := h.mobileChange(now, &e); c.addr != "" {
		t.Fatal("repeat")
	}
	source = "[]"
	if c, _ := h.mobileChange(now, nil); c.addr != "" || verify != 1 || discover != 1 {
		t.Fatal("normal traffic probed")
	}
}
func TestRoamPath(t *testing.T) {
	base := counters{"magicsock_recv_data_derp": 4, "magicsock_send_data_derp": 4, "magicsock_recv_data_ipv4": 2, "magicsock_send_data_ipv4": 2}
	current := counters{"magicsock_recv_data_derp": 4, "magicsock_send_data_derp": 4, "magicsock_recv_data_ipv4": 3, "magicsock_send_data_ipv4": 3}
	a := client{Token: "a", Path: "relay", rx: 8, tx: 2}
	b := client{Token: "a", Path: "direct", rx: 9, tx: 3}
	if checkPath(base, current, a, b, true) != "direct" || checkPath(base, current, a, b, false) != "unconfirmed" {
		t.Fatal("direct")
	}
	current["magicsock_recv_data_derp"]++
	current["magicsock_send_data_derp"]++
	if checkPath(base, current, a, b, true) != "unconfirmed" {
		t.Fatal("mixed paths")
	}
	b.Path = "relay"
	if checkPath(base, current, a, b, true) != "relay" {
		t.Fatal("relay")
	}
	b.Token = "other"
	if checkPath(base, current, a, b, true) != "unconfirmed" {
		t.Fatal("switched peer")
	}
}

func TestFollowMobileTraffic(t *testing.T) {
	for _, mode := range []string{"already direct", "direct after discovery", "stay relayed", "low memory", "withdrawn"} {
		t.Run(mode, func(t *testing.T) {
			f := fixture{armed: true, approved: true, advertised: true, live: true}
			h := f.host(t)
			base := h.run
			direct := mode == "already direct"
			received, sent := 0, 0
			count := byte('1')
			h.file = func(s string) string {
				if s == "/proc/meminfo" {
					if mode == "low memory" && sent != 0 {
						return "MemAvailable: 24575 kB"
					}
					return "MemAvailable: 24576 kB"
				}
				return "1"
			}
			h.run = func(a ...string) (string, bool) {
				switch strings.Join(a, " ") {
				case "tailscale status --json":
					cur := ""
					if direct {
						cur = "192.0.2.5:1234"
					}
					n := string(count)
					return `{"BackendState":"Running","TailscaleIPs":["100.75.2.7"],"Self":{"ID":"private-id","Online":true,"ExitNodeOption":true},"Peer":{"a":{"OS":"iOS","Active":true,"Online":true,"CurAddr":"` + cur + `","Relay":"test","TailscaleIPs":["100.77.2.3"],"RxBytes":` + n + `,"TxBytes":` + n + `}}}`, true
				case "tailscale debug peer-endpoint-changes 100.77.2.3":
					return motion, true
				case "tailscale ping --until-direct=false --c=1 --timeout=2s 100.77.2.3":
					sent++
					direct = mode == "direct after discovery"
					return "pong from mobile in 15ms", true
				case "tailscale ping --tsmp --c=1 --timeout=2s 100.77.2.3":
					received++
					count++
					return "pong from mobile in 200ms", true
				case "tailscale debug metrics":
					relay, udp := "0", string(count)
					if !direct {
						relay, udp = udp, relay
					}
					return "magicsock_recv_data_derp " + relay + "\nmagicsock_send_data_derp " + relay + "\nmagicsock_recv_data_ipv6 " + udp + "\nmagicsock_send_data_ipv6 " + udp, true
				}
				return base(a...)
			}
			now, _ := time.Parse(time.RFC3339, "2026-12-19T12:00:07Z")
			p, at := h.mobileChange(now, nil)
			if p.addr == "" {
				t.Fatal("missing mobile")
			}
			if mode == "withdrawn" {
				f.armed = false
			}
			e := h.follow(p, at, func(time.Duration) {
				if mode == "already direct" {
					count++
				}
			})
			want, disco, tsmp := "direct", 1, 1
			switch mode {
			case "already direct":
				disco, tsmp = 0, 0
			case "withdrawn":
				want, disco, tsmp = "unconfirmed", 0, 0
			case "stay relayed":
				want = "relay"
			case "low memory":
				want, tsmp = "unconfirmed", 0
			}
			if e.Result != want || sent != disco || received != tsmp || f.writes != 0 {
				t.Fatal(e, sent, received, f.writes)
			}
		})
	}
}

func TestRecoveryHistory(t *testing.T) {
	log := history{Roam: &event{At: 100, Elapsed: 3000, Before: "relay", After: "direct", Action: "discover", Result: "direct"}}
	log.note(event{At: 123, Elapsed: 9000, Before: "relay", After: "relay", Action: "rebuild", Result: "reconnected"})
	log.note(event{At: 130, Elapsed: 100, Before: "direct", Action: "check", Result: "answered"})
	b, _ := json.Marshal(log)
	read := decodeHistory(b)
	if read.Incident == nil || read.Incident.At != 123 || read.Roam == nil || read.Roam.At != 100 || read.Last != "answered" {
		t.Fatal("lost history")
	}
	if bad := decodeHistory([]byte(strings.ReplaceAll(string(b), "relay", "private-string"))); bad.Incident != nil || bad.Roam != nil {
		t.Fatal("unvalidated history")
	}
	if decodeHistory([]byte("reconnected")).Last != "reconnected" {
		t.Fatal("old status")
	}
}
