// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

func TestFlowSummary(t *testing.T) {
	for _, s := range []string{"stalled", "checked", "failed", "timeout", "unconfirmed", "private.invalid"} {
		st := mediaState{Events: map[string]runtime.MediaEvent{"AI": {To: "pool:private", At: 20}},
			Watch: runtime.FlowWatch{Paths: map[string]runtime.FlowSample{"AI": {Tag: 998, Upload: 32, Download: 7532, At: 42, Signal: s}}}}
		m := recoverySummary(st, 46)
		raw, _ := json.Marshal(m)
		if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "998") || strings.Contains(string(raw), "7532") {
			t.Fatal("leaked observation")
		}
		if s == "private.invalid" {
			if len(m) != 0 {
				t.Fatal("untrusted category")
			}
		} else if x, ok := m["AI"].(map[string]any); !ok || len(x) != 1 || x["signal"] != s {
			t.Fatal(m)
		}
		if len(recoverySummary(st, 41))+len(recoverySummary(st, 88)) != 0 {
			t.Fatal("stale signal")
		}
		st.Events["AI"] = runtime.MediaEvent{At: 43, To: "REJECT"}
		if len(recoverySummary(st, 46)) != 0 {
			t.Fatal("selection changed")
		}
	}
	for reason, want := range map[string]string{"front": "front", "front_timeout_retry": "front_timeout", "timeout_retry": "timeout", "landing": "failed", "site": "site", "unconfirmed": "unconfirmed"} {
		st := mediaState{Events: map[string]runtime.MediaEvent{"AI": {To: "REJECT", At: 10, Recheck: reason}}, Budgets: map[string]runtime.MediaBudget{"AI": {Tried: 2, Due: 35}}}
		x := recoverySummary(st, 30)["AI"].(map[string]any)
		if x["signal"] != want || x["wait"] != int64(5) || x["rejected_for"] != int64(20) {
			t.Fatal(x)
		}
	}
	st := mediaState{Events: map[string]runtime.MediaEvent{"HQ_IP": {To: "pool:pool", Retry: true}}}
	if recoverySummary(st, 47)["HQ_IP"].(map[string]any)["signal"] != "dns" {
		t.Fatal("missing DNS retry")
	}
}

func TestFlowStorageBound(t *testing.T) {
	p := compiler.Paths{RunDir: t.TempDir()}
	st := mediaState{Generation: "applied", Events: map[string]runtime.MediaEvent{"AI": {To: "pool:pool"}}, Budgets: map[string]runtime.MediaBudget{"AI": {Due: 106}}}
	st.Watch.Paths = map[string]runtime.FlowSample{"AI": {At: 40, Signal: strings.Repeat("x", 4096)}}
	st.Watch.Cooldown = 123
	if !saveMedia(p, st) {
		t.Fatal("lost recovery state")
	}
	restored := loadMedia(p, st.Generation, st.Core)
	if restored.Budgets["AI"].Due != 106 || len(restored.Watch.Paths) != 0 || restored.Watch.Cooldown != 123 {
		t.Fatal("optional evidence displaced normal recovery")
	}
	if s := loadMedia(p, "next", st.Core); s.Watch.Cooldown != 0 || len(s.Budgets) != 0 {
		t.Fatal("generation bleed")
	}
}

func TestFlowSummarySharedPool(t *testing.T) {
	st := mediaState{Events: map[string]runtime.MediaEvent{"NETFLIX": {To: "pool:p", At: 20}},
		Watch: runtime.FlowWatch{Paths: map[string]runtime.FlowSample{
			"pool:p": {At: 42, Signal: "stalled"}, "NETFLIX": {At: 42, Signal: "checked"},
			"pool:private": {At: 42, Signal: "failed"}, "private": {At: 42, Signal: "failed"},
		}}}
	if m := recoverySummary(st, 45); len(m) != 2 || m["pool:p"] == nil || m["NETFLIX"] == nil {
		t.Fatal(m)
	}
	st.Events["NETFLIX"] = runtime.MediaEvent{At: 43, To: "REJECT"}
	if m := recoverySummary(st, 45); len(m) > 0 {
		t.Fatal(m)
	}
}

func TestDiagnosticLimitsAndFullRecoverySnapshot(t *testing.T) {
	for _, tc := range []struct {
		kb, size int
		want     string
	}{
		{31, 0, "memory"}, {32, 0, "memory"}, {39, 0, "memory"},
		{40, 0, "unavailable"}, {40, 32 << 10, ""}, {40, 32769, "table"},
	} {
		if got := observationLimit(tc.kb*1024, true, make([]byte, tc.size)); got != tc.want {
			t.Fatal(tc, got)
		}
	}
	p := compiler.Paths{RunDir: t.TempDir()}
	st := loadMedia(p, "g4-20261218T015900Z-aaaaaaaa", "10:100")
	st.Fronts = map[string]runtime.MediaEvent{}
	names := []string{"YOUTUBE", "NETFLIX", "STREAM", "AI", "HQ_IP"}
	var cfg []any
	for _, c := range "abcdefgh" {
		id := strings.Repeat(string(c), 16)
		names = append(names, "exit:"+id, "front:"+id)
		cfg = append(cfg, map[string]any{"id": id, "fast_recovery": true})
	}
	cfg = append(cfg, map[string]any{"id": "off"})
	if len(recoveryTargets(nil, map[string]any{"exit_groups": cfg})) != 8 {
		t.Fatal("unexpected opt-in count")
	}
	for _, k := range names {
		dst := st.Events
		if strings.HasPrefix(k, "front:") {
			dst = st.Fronts
		}
		dst[k] = runtime.MediaEvent{At: 1700000000, To: "REJECT", From: "pool:aaaaaaaaaaaaaaaa", Retry: true, Recheck: "front_timeout_retry", Previous: 1699999999}
		st.Budgets[k] = runtime.MediaBudget{Tried: 3, Due: 1700000010, Seen: 1700000000, Pending: 1}
	}
	if !saveMedia(p, st) {
		t.Fatal("full snapshot exceeded budget")
	}
	got := loadMedia(p, st.Generation, st.Core)
	if len(recoverySummary(got, 1700000001)) != len(names) {
		t.Fatal("incomplete recovery summary")
	}
	for _, k := range names {
		if got.Budgets[k] != st.Budgets[k] {
			t.Fatal("lost budget", k)
		}
	}
}
