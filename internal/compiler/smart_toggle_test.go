// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"strings"
	"testing"
)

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

// v2.0.0: uselightgbm is emitted on the auto groups only when the intent
// asks for it AND the installed core is a Smart build; it lives in the
// owned proxy-groups section, so toggling it is a hot-reload change.
func TestSmartLightGBMEmission(t *testing.T) {
	for _, c := range []struct {
		name string
		on   bool
		env  Env
		want bool
	}{
		{"off + smart core", false, Env{CoreChecked: true, CoreSmart: "yes", Core: "v1.19.34"}, false},
		{"on + official core", true, Env{CoreChecked: true, CoreSmart: "no", Core: "v1.19.34"}, false},
		{"on + unknown core", true, Env{}, false},
		{"on + smart core", true, Env{CoreChecked: true, CoreSmart: "yes", Core: "v1.19.34"}, true},
	} {
		doc := fixtureDoc()
		if c.on {
			g, _ := doc["general"].(map[string]any)
			if g == nil {
				g = map[string]any{}
				doc["general"] = g
			}
			g["smart_lightgbm"] = true
		}
		v, err := CompileEnv(mustV4(t, doc), skeleton(t), c.env)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		text := string(v.text)
		if got := strings.Contains(text, "\n    uselightgbm: true\n"); got != c.want {
			t.Fatalf("%s: uselightgbm present=%v", c.name, got)
		}
		if c.want {
			off, _ := CompileEnv(mustV4(t, fixtureDoc()), skeleton(t), c.env)
			if !HotReloadable(off.text, v.text) {
				t.Fatalf("toggling smart_lightgbm must be hot-reloadable")
			}
			if n, m := strings.Count(text, "uselightgbm"), strings.Count(text, "\n    type: url-test\n"); n != m || n == 0 {
				t.Fatalf("uselightgbm on %d of %d url-test groups", n, m)
			}
		}
	}
}
