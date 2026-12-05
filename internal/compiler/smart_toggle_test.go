// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import "testing"

// v1.5.0 PR A Tier 1: Smart is effective when the intent says "on", or when
// the intent leaves it unset and the OpenClash settings enable it. A Smart
// setting over a non-Smart core binary makes OpenClash download a core at
// start and disable itself when that fails, so sync refuses it.
func TestSmartCoreMismatch(t *testing.T) {
	mk := func(v any) Mode {
		md := Mode{Kind: ModeV4}
		g := map[string]any{}
		if v != nil {
			g["smart_core"] = v
		}
		md.Intent.Doc = map[string]any{"general": g}
		return md
	}
	cases := []struct {
		name   string
		intent any
		env    Env
		fail   bool
	}{
		{"on + smart core", "on", Env{CoreChecked: true, CoreSmart: "yes"}, false},
		{"on + official core", "on", Env{CoreChecked: true, CoreSmart: "no"}, true},
		{"off + official core", "off", Env{CoreChecked: true, CoreSmart: "no"}, false},
		{"off + smart core", "off", Env{CoreChecked: true, CoreSmart: "yes"}, false}, // a Smart build runs Meta groups
		{"unset, uci smart, official core", nil, Env{CoreChecked: true, CoreSmart: "no", UCISmart: true}, true},
		{"unset, uci meta, official core", nil, Env{CoreChecked: true, CoreSmart: "no"}, false},
		{"on, core flavor unknown", "on", Env{CoreChecked: true, CoreSmart: ""}, false},
		{"on, no core installed", "on", Env{}, false},
	}
	for _, c := range cases {
		fs := smartGate(mk(c.intent), c.env)
		if got := len(fs) == 1 && fs[0].Code == "smart_core_mismatch" && fs[0].Path == "core"; got != c.fail {
			t.Errorf("%s: mismatch=%v (%v), want %v", c.name, got, fs, c.fail)
		}
	}
	if SmartSetting(mk("on")) != "on" || SmartSetting(mk(nil)) != "" || SmartSetting(mk("off")) != "off" {
		t.Fatal("SmartSetting")
	}
}
