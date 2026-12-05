//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"os"
	"strings"
	"testing"
)

// v1.5.0 PR A Tier 1: a v4 apply writes the three Smart keys together only
// when the intent sets general.smart_core; unset leaves them untouched.
func TestApplySmartToggleUCI(t *testing.T) {
	for _, c := range []struct {
		val  any
		want []string
		none bool
	}{
		{"on", []string{"set openclash.config.smart_enable=1", "set openclash.config.auto_smart_switch=1", "set openclash.config.core_type=Smart"}, false},
		{"off", []string{"set openclash.config.smart_enable=0", "set openclash.config.auto_smart_switch=0", "set openclash.config.core_type=Meta"}, false},
		{nil, nil, true},
	} {
		b := newV4Box(t)
		doc := v4Doc(true)
		if c.val != nil {
			doc["general"].(map[string]any)["smart_core"] = c.val
		}
		writeV4(t, b.etc, doc, 1)
		gen := b.sync(t)
		e, s := b.engine(true)
		e.GenerationID = gen
		code := e.Apply(context.Background())
		e.Close()
		if code != ExitOK {
			t.Fatalf("%v: apply %d\n%s", c.val, code, s.text())
		}
		ul, _ := os.ReadFile(b.uciLog)
		for _, w := range c.want {
			if !strings.Contains(string(ul), w) {
				t.Fatalf("%v: missing %q in\n%s", c.val, w, ul)
			}
		}
		if c.none && (strings.Contains(string(ul), "smart_enable=") || strings.Contains(string(ul), "core_type=") || strings.Contains(string(ul), "auto_smart_switch=")) {
			t.Fatalf("unset smart_core must not write Smart keys:\n%s", ul)
		}
	}
}
