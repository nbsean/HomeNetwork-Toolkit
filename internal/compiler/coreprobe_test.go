// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"testing"
)

// v1.5.0 PR A Tier 0: an unreadable core version (Smart / alpha builds) is
// accepted for an inbound protocol only when the installed core parsed a
// synthetic listener of that protocol (InCaps).
func TestCoreGateTier0CapabilityProbe(t *testing.T) {
	md := Mode{Kind: ModeV4}
	md.Intent.Doc = map[string]any{"inbound": map[string]any{"enabled": true, "listeners": []any{
		map[string]any{"id": "t1", "mode": "public", "protocol": "trojan", "listen": "0.0.0.0", "port": 24462}}}}
	cases := []struct {
		name string
		env  Env
		want bool // gate passes
	}{
		{"version ok", Env{CoreChecked: true, Core: "v1.19.3"}, true},
		{"version old", Env{CoreChecked: true, Core: "v1.19.2"}, false},
		{"unreadable, not probed", Env{CoreChecked: true}, false},
		{"unreadable, probe supported", Env{CoreChecked: true, InCaps: map[string]bool{"trojan": true}}, true},
		{"unreadable, probe unsupported", Env{CoreChecked: true, InCaps: map[string]bool{"trojan": false}}, false},
		{"unreadable, other protocol probed", Env{CoreChecked: true, InCaps: map[string]bool{"anytls": true}}, false},
		{"old version never rescued by a probe", Env{CoreChecked: true, Core: "v1.19.2", InCaps: map[string]bool{"trojan": true}}, false},
	}
	for _, c := range cases {
		if got := len(coreGate(md, c.env)) == 0; got != c.want {
			t.Errorf("%s: gate pass=%v, want %v", c.name, got, c.want)
		}
	}
	// outbound requirements stay version-only: a probe never rescues them
	if !(len(ProbeProtocols(md)) == 1 && ProbeProtocols(md)[0] == "trojan") {
		t.Fatalf("probe protocols %v", ProbeProtocols(md))
	}
	md.Intent.Doc["inbound"] = map[string]any{"enabled": true, "listeners": []any{
		map[string]any{"id": "s1", "mode": "public", "protocol": "ss2022", "listen": "0.0.0.0", "port": 24463}}}
	if len(ProbeProtocols(md)) != 0 {
		t.Fatalf("base-core protocol needs no probe: %v", ProbeProtocols(md))
	}
}
