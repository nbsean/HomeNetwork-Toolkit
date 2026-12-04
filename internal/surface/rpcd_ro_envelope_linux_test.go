//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

// §20 envelope guards: the Go tables and contracts/envelope.schema.json must
// agree exactly, so a code can never ship without being in the contract.

var (
	reSnake   = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	reErrCode = regexp.MustCompile(`^E_[A-Z0-9_]+$`)
)

func enumOf(t *testing.T, set schemaSet, file, def string) []string {
	t.Helper()
	defs, _ := set[file]["$defs"].(map[string]any)
	node, _ := defs[def].(map[string]any)
	list, _ := node["enum"].([]any)
	out := make([]string, 0, len(list))
	for _, v := range list {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("%s#/$defs/%s: non-string enum entry %v", file, def, v)
		}
		out = append(out, s)
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestEnvelopeCodesMatchTheContract(t *testing.T) {
	set := loadContracts(t)
	codes := enumOf(t, set, "envelope.schema.json", "code")
	inCodes := map[string]bool{}
	var errCodes []string
	for _, c := range codes {
		inCodes[c] = true
		if strings.HasPrefix(c, "E_") {
			errCodes = append(errCodes, c)
		}
	}
	// every success code the code emits is listed, and the E_* half is exactly
	// error.schema.json's enum
	for _, m := range sortedKeys(envelopeOutcomeCodes) {
		if !inCodes[envelopeOutcomeCodes[m]] {
			t.Fatalf("%s outcome code %q not in envelope.schema.json", m, envelopeOutcomeCodes[m])
		}
	}
	if !inCodes[outcomeCode("a_method_without_a_token")] || outcomeCode("x") != "ok" {
		t.Fatalf("generic outcome code missing")
	}
	want := enumOf(t, set, "error.schema.json", "code")
	sort.Strings(want)
	sort.Strings(errCodes)
	if strings.Join(want, ",") != strings.Join(errCodes, ",") {
		t.Fatalf("envelope E_* codes %v != error enum %v", errCodes, want)
	}
	for _, c := range codes {
		if strings.HasPrefix(c, "E_") {
			if !reErrCode.MatchString(c) { // frozen upper-snake error set
				t.Fatalf("error code %q is not ASCII upper snake_case", c)
			}
			continue
		}
		if !reSnake.MatchString(c) {
			t.Fatalf("envelope code %q is not ASCII snake_case", c)
		}
	}
	// the state and task-state sets are closed too
	for _, s := range enumOf(t, set, "envelope.schema.json", "state") {
		if !reSnake.MatchString(s) {
			t.Fatalf("state code %q is not ASCII snake_case", s)
		}
	}
	taskStates := enumOf(t, set, "envelope.schema.json", "task_state")
	props, _ := set["task_status.schema.json"]["properties"].(map[string]any)
	stateNode, _ := props["state"].(map[string]any)
	list, _ := stateNode["enum"].([]any)
	var got []string
	for _, v := range list {
		got = append(got, v.(string))
	}
	sort.Strings(taskStates)
	sort.Strings(got)
	if strings.Join(taskStates, ",") != strings.Join(got, ",") {
		t.Fatalf("task_state %v != task_status state %v", taskStates, got)
	}
}

func TestEnvelopeDetailCodesMatchTheContract(t *testing.T) {
	set := loadContracts(t)
	enum := enumOf(t, set, "envelope.schema.json", "detail_code")
	inEnum := map[string]bool{}
	for _, c := range enum {
		inEnum[c] = true
		if !reSnake.MatchString(c) {
			t.Fatalf("detail code %q is not ASCII snake_case", c)
		}
	}
	seen := map[string]bool{}
	for _, detail := range sortedKeys(detailCodes) {
		code := detailCodes[detail]
		if !inEnum[code] {
			t.Fatalf("detail %q maps to %q, absent from envelope.schema.json", detail, code)
		}
		if seen[code] {
			t.Fatalf("detail code %q is mapped twice", code)
		}
		seen[code] = true
	}
	for _, c := range enum {
		if !seen[c] {
			t.Fatalf("detail code %q is in the contract but no detail maps to it", c)
		}
	}
}

func TestEnvelopeReasonCodes(t *testing.T) {
	cases := map[string]string{
		"action_busy":       "action_busy",
		"deadline_exceeded": "deadline_exceeded",
		"deploy_budget":     "deploy_budget",
		"not_configured":    "not_configured",
		"script_missing":    "script_missing",
		"stale_generation":  "stale_generation",
		"unknown_action":    "unknown_action",
		"never_pulled":      "never_pulled",
		"empty_whitelist":   "empty_whitelist",
		"deadline_exceeded;wind_down_cap_reached":                             "deadline_exceeded",
		"deadline_exceeded;wind_down_cap_reached;action_panic":                "deadline_exceeded",
		"deadline_exceeded;action_exit=2,action_result=APPLY_FAILED_RESTORED": "deadline_exceeded",
		"pull_timeout":   "pull_timeout",
		"":               "other",
		";;":             "other",
		"Bad Reason 2":   "bad_reason_2",
		"2_starts_digit": "other",
	}
	for in, want := range cases {
		if got := reasonCode(in); got != want {
			t.Fatalf("reasonCode(%q) = %q, want %q", in, got, want)
		}
	}
	// every reason literal the repo can produce keeps a snake_case class
	for _, r := range []string{"request", "panel_url", "deploy_pat", "vps_not_whitelisted", "script",
		"remote_incomplete", "export_node_missing", "import_unavailable"} {
		if got := reasonCode(r); got != r {
			t.Fatalf("reasonCode(%q) = %q", r, got)
		}
	}
}

func TestEnvelopeShape(t *testing.T) {
	ok := envelopeOK("status_ok", envelopeStates(map[string]string{"runtime": "running"}))
	if ok["ok"] != true || ok["code"] != "status_ok" {
		t.Fatalf("envelopeOK: %v", ok)
	}
	data, _ := ok["data"].(map[string]any)
	states, _ := data["states"].(map[string]any)
	if states["runtime"] != "running" {
		t.Fatalf("envelopeStates: %v", ok)
	}
	if _, has := envelopeOK("snapshots_ok", nil)["data"]; has {
		t.Fatalf("empty data must be omitted")
	}
	bad := envelopeErr("E_PENDING_TX", "an unfinished transaction exists; only task_start_rollback is allowed", "")
	if bad["ok"] != false || bad["code"] != "E_PENDING_TX" || bad["detail_code"] != "pending_transaction" {
		t.Fatalf("envelopeErr: %v", bad)
	}
	if _, has := bad["path"]; has {
		t.Fatalf("empty path must be omitted")
	}
	if e := envelopeErr("E_VALIDATION", "dynamic diagnostic 42", "groups"); e["path"] != "groups" {
		t.Fatalf("envelopeErr path: %v", e)
	} else if _, has := e["detail_code"]; has {
		t.Fatalf("unknown detail must not invent a code: %v", e)
	}
}
