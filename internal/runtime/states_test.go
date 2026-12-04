// SPDX-License-Identifier: GPL-3.0-or-later

package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Every §20 state code the runtime can emit must be in the contract's closed
// state set, and every legacy string must stay exactly as recorded by the
// v1/v2 compat goldens (the clients read them).
func TestStateCodesMatchTheContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "envelope.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	defs, _ := doc["$defs"].(map[string]any)
	state, _ := defs["state"].(map[string]any)
	list, _ := state["enum"].([]any)
	enum := map[string]bool{}
	for _, v := range list {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("non-string state enum entry %v", v)
		}
		enum[s] = true
	}
	all := []stateText{stUnknown, stConfigured, stNotConfigured, stLoaded, stNotLoaded,
		stRunning, stFailed, stNotRunning}
	seen := map[string]bool{}
	for _, st := range all {
		if !enum[st.code] {
			t.Fatalf("state code %q is not in contracts/envelope.schema.json", st.code)
		}
		if seen[st.code] {
			t.Fatalf("state code %q is declared twice", st.code)
		}
		seen[st.code] = true
		if st.zh == "" {
			t.Fatalf("state code %q has no legacy text", st.code)
		}
	}
	if len(enum) != len(seen) {
		t.Fatalf("contract has %d state codes, the runtime declares %d", len(enum), len(seen))
	}
	// the legacy values are frozen wire strings (luci 1.0.0-22, homenet-web)
	frozen := map[string]string{
		"unknown": "未知", "configured": "已配置", "not_configured": "未配置", "loaded": "已加载",
		"not_loaded": "未加载", "running": "运行中", "failed": "失败", "not_running": "未运行",
	}
	for _, st := range all {
		if frozen[st.code] != st.zh {
			t.Fatalf("legacy text of %q changed: %q != %q", st.code, st.zh, frozen[st.code])
		}
	}
}
