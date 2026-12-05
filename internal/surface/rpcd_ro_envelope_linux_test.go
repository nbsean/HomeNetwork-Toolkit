// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v1.4 A1 §20 envelope tests. The production tables live in
// rpcd_ro_envelope.go; the frozen pins below are independent copies, so a
// table edit without a contract decision fails here.

var frozenStates = map[string]string{
	"未知": "unknown", "已配置": "configured", "未配置": "not_configured", "已加载": "loaded", "未加载": "not_loaded",
	"运行中": "running", "失败": "failed", "未运行": "stopped", "P1 被动只读，不做主动探测": "passive_read_only",
}

var frozenDetails = map[string]string{
	// v1.5.0 PR A settled-health reasons (identity mapping)
	"proxy_disabled_after_restore": "proxy_disabled_after_restore", "proxy_service_not_running": "proxy_service_not_running",
	"core_not_running": "core_not_running", "core_ambiguous": "core_ambiguous", "core_config_mismatch": "core_config_mismatch",
	"core_unstable": "core_unstable", "controller_unreachable": "controller_unreachable",
	"usage: homenet list|call <method>": "usage", "usage: homenet call <method>": "usage",
	"unsupported method": "unsupported_method", "snapshot directory unavailable": "snapshot_dir_unavailable",
	"parameters must be empty, {} or null": "invalid_params", "invalid parameters": "invalid_params",
	"invalid scope or groups": "invalid_scope_or_groups", "invalid generation_id": "invalid_generation_id",
	"unknown parameter": "unknown_param", "invalid snapshot name": "invalid_snapshot_name",
	"invalid confirm": "invalid_confirm", "confirm is required": "confirm_required", // v1.6.0 PR D
	"invalid confirm_window": "invalid_confirm_window", // v1.6.0 PR H
	"intent.json invalid":    "intent_invalid", "stale_generation": "stale_generation",
	"an unfinished transaction exists; only task_start_rollback is allowed": "pending_tx",
	"cannot resolve own executable":                                         "self_exe_unresolved", "another task is active": "task_busy",
	"task start failed": "task_start_failed", "task_id is required and must match the task id format": "task_id_invalid",
	"task not found": "task_not_found", "task file unreadable": "task_file_unreadable",
	"confirm must equal the vps_id": "confirm_mismatch", "vps_id is not whitelisted": "vps_not_whitelisted",
}

func schemaEnum(t *testing.T, set schemaSet, def string) []string {
	t.Helper()
	defs, _ := set["envelope.schema.json"]["$defs"].(map[string]any)
	d, _ := defs[def].(map[string]any)
	var out []string
	for _, v := range asList(d["enum"]) {
		out = append(out, v.(string))
	}
	sort.Strings(out)
	return out
}

func uniqSorted(m map[string]string, extra ...string) []string {
	seen := map[string]bool{}
	for _, v := range m {
		seen[v] = true
	}
	for _, v := range extra {
		seen[v] = true
	}
	var out []string
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Production tables == frozen pins, and both == the schema enums (two-way).
func TestEnvelopeTablesFrozenAndMatchSchema(t *testing.T) {
	for zh, code := range frozenStates {
		if got := stateCode(zh); got != code {
			t.Fatalf("stateCode(%q) = %q, frozen %q", zh, got, code)
		}
	}
	for d, code := range frozenDetails {
		if got := detailCode(d); got != code {
			t.Fatalf("detailCode(%q) = %q, frozen %q", d, got, code)
		}
	}
	for _, unknown := range []string{"", "新状态", "running", "Task not found"} { // planted unknowns
		if stateCode(unknown) != "" || detailCode(unknown) != "" {
			t.Fatalf("unknown value %q mapped", unknown)
		}
	}
	for _, c := range vaultFieldCodes() {
		if !vaultFieldCode(c) {
			t.Fatalf("vault code %q not passed through", c)
		}
	}
	if vaultFieldCode("brand_new_code") || vaultFieldCode("") { // planted: an unlisted field code never reaches detail_code
		t.Fatal("unlisted field code passed through")
	}
	if e := envelopeOf(map[string]any{"ok": false, "error": "E_VALIDATION", "errors": []any{map[string]any{"path": "x", "code": "brand_new_code"}}}); e["detail_code"] != nil || e["path"] != "x" {
		t.Fatalf("unlisted field code envelope %v", e)
	}
	set := loadContracts(t)
	if got, want := schemaEnum(t, set, "state"), uniqSorted(frozenStates); !reflect.DeepEqual(got, want) {
		t.Fatalf("state enum %v, tables %v", got, want)
	}
	if got, want := schemaEnum(t, set, "detail_code"), uniqSorted(frozenDetails, vaultFieldCodes()...); !reflect.DeepEqual(got, want) {
		t.Fatalf("detail_code enum %v, tables+vault codes %v", got, want)
	}
	// envelope code enum == error enum + "ok"
	ed, _ := set["error.schema.json"]["$defs"].(map[string]any)
	ec, _ := ed["code"].(map[string]any)
	codes := []string{"ok"}
	for _, v := range asList(ec["enum"]) {
		codes = append(codes, v.(string))
	}
	sort.Strings(codes)
	if got := schemaEnum(t, set, "code"); !reflect.DeepEqual(got, codes) {
		t.Fatalf("envelope code enum %v, error enum + ok %v", got, codes)
	}
}

func vaultFieldCodes() []string {
	return []string{vault.CodeConflict, vault.CodeCount, vault.CodeDuplicate, vault.CodeEnum, vault.CodePattern, vault.CodeRange,
		vault.CodeRefMissing, vault.CodeRefType, vault.CodeRequired, vault.CodeSensitive, vault.CodeType, vault.CodeUnknownKey}
}

// Source coverage (go/ast): every non-ASCII string literal in the runtime
// reply builders is a state-table key, and every detail literal handed to
// emitError / emitBusiness (and returned by checkStartParams /
// checkGenerationEntry) is a detail-table key. No allowlist.
func TestEnvelopeSourceCoverage(t *testing.T) {
	fset := token.NewFileSet()
	lit := func(e ast.Expr) (string, bool) {
		b, ok := e.(*ast.BasicLit)
		if !ok || b.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(b.Value)
		return s, err == nil
	}
	for _, f := range []string{"runtime.go", "audit.go"} {
		file, err := parser.ParseFile(fset, filepath.Join("..", "runtime", f), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if e, ok := n.(ast.Expr); ok {
				if s, ok := lit(e); ok && !isASCII(s) && stateCode(s) == "" {
					t.Errorf("runtime/%s: non-ASCII literal %q has no state code", f, s)
				}
			}
			return true
		})
	}
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				id, ok := x.Fun.(*ast.Ident)
				if ok && (id.Name == "emitError" || id.Name == "emitBusiness") && len(x.Args) == 3 {
					if s, ok := lit(x.Args[2]); ok && detailCode(s) == "" {
						t.Errorf("%s: emit detail %q has no detail code", f, s)
					}
				}
			case *ast.FuncDecl:
				if x.Name.Name == "checkStartParams" || x.Name.Name == "checkGenerationEntry" {
					ast.Inspect(x, func(m ast.Node) bool {
						if r, ok := m.(*ast.ReturnStmt); ok && len(r.Results) > 0 {
							last := r.Results[len(r.Results)-1]
							if s, ok := lit(last); ok && s != "" && detailCode(s) == "" {
								t.Errorf("%s %s: returned detail %q has no detail code", f, x.Name.Name, s)
							}
						}
						return true
					})
				}
			}
			return true
		})
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func envDef(method string, body map[string]any) string {
	if body["ok"] != true {
		return "plain_envelope"
	}
	switch method {
	case "status":
		return "status_envelope"
	case "audit":
		return "audit_envelope"
	}
	return "plain_envelope"
}

// checkEnvelope validates one live reply's envelope strictly and checks it
// against the legacy fields of the same body.
func checkEnvelope(t *testing.T, set schemaSet, method string, m map[string]any) map[string]any {
	t.Helper()
	env, ok := m["envelope"].(map[string]any)
	if !ok {
		t.Fatalf("%s: no envelope in reply", method)
	}
	def := envDef(method, m)
	if msg := set.validate("envelope.schema.json", map[string]any{"$ref": "#/$defs/" + def}, env, "$"); msg != "" {
		t.Fatalf("%s envelope vs %s: %s", method, def, msg)
	}
	if env["ok"] != m["ok"] {
		t.Fatalf("%s: envelope.ok %v body.ok %v", method, env["ok"], m["ok"])
	}
	if m["ok"] == true {
		if env["code"] != "ok" {
			t.Fatalf("%s: ok reply with code %v", method, env["code"])
		}
	} else {
		want := m["code"]
		if want == nil {
			want = m["error"]
		}
		if env["code"] != want {
			t.Fatalf("%s: envelope.code %v, body code/error %v", method, env["code"], want)
		}
		if m["code"] != nil && m["error"] != nil && m["code"] != m["error"] {
			t.Fatalf("%s: body code %v != error %v", method, m["code"], m["error"])
		}
		if errs := asList(m["errors"]); len(errs) > 0 {
			if p, _ := errs[0].(map[string]any)["path"].(string); p != "" && env["path"] != p {
				t.Fatalf("%s: envelope.path %v, errors[0].path %q", method, env["path"], p)
			}
		}
	}
	return env
}

// Every reply of the v2 call set + status/audit/snapshots/secret_list/
// nezha_status + a live task + an E_VALIDATION from a VPS field error and
// from a cfg method: strict envelope, consistent with the legacy body.
func TestEnvelopeLiveRepliesStrict(t *testing.T) {
	set := loadContracts(t)
	b := nzBox(t)
	b.env = append(b.env, "HOMENET_ENVCHECK_CACHE="+filepath.Join(b.root, "envcache", "env.json"))
	writeV2Records(t, b.run)
	n := 0
	call := func(method, in string) map[string]any {
		t.Helper()
		m, _, _ := b.call(method, in)
		checkEnvelope(t, set, method, m)
		n++
		return m
	}
	for _, c := range v2Calls() {
		call(c[0], c[1])
	}
	for _, mth := range []string{"status", "audit", "snapshots", "secret_list", "nezha_status", "intent_get", "audit_v4"} {
		call(mth, "")
	}
	st := call("status", "")
	if e := st["envelope"].(map[string]any); e["data"] == nil {
		t.Fatalf("status envelope has no data.states")
	}
	states := st["envelope"].(map[string]any)["data"].(map[string]any)["states"].(map[string]any)
	rt := st["runtime"].(map[string]any)["state"].(string)
	if states["runtime"] != frozenStates[rt] {
		t.Fatalf("status runtime: legacy %q, code %v", rt, states["runtime"])
	}
	au := call("audit", "")
	if e := au["envelope"].(map[string]any); e["data"] == nil {
		t.Fatalf("audit envelope has no data.states")
	}
	ports := au["ports"].(map[string]any)
	ast := au["envelope"].(map[string]any)["data"].(map[string]any)["states"].(map[string]any)
	if ast["ports_note"] != frozenStates[ports["note"].(string)] || ast["ports_listening"] != frozenStates[ports["listening"].(string)] {
		t.Fatalf("audit ports states %v vs legacy %v", ast, ports)
	}
	// E_VALIDATION path parity: a VPS field error ([]vault.FieldError, emitVPSFieldError) and a
	// cfg intent_set rejection ([]any after the guard's JSON round trip). Both MUST be E_VALIDATION.
	vps := call("task_start_vps_deploy", js(t, vdParams(map[string]any{"port": 80})))
	cb := newCfgBox(t)
	cb.seed()
	cb.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	bad := minimalIntent()
	bad["CANARY"] = 1
	cfgM, _, _ := cb.call("intent_set", js(t, map[string]any{"base_revision": 1, "intent": bad}))
	checkEnvelope(t, set, "intent_set", cfgM)
	for name, m := range map[string]map[string]any{"vps": vps, "cfg": cfgM} {
		errs := asList(m["errors"])
		if m["ok"] != false || m["error"] != "E_VALIDATION" || len(errs) == 0 {
			t.Fatalf("%s: expected E_VALIDATION with errors, got %v / %v", name, m["error"], m["errors"])
		}
		env := m["envelope"].(map[string]any)
		e0 := errs[0].(map[string]any)
		if env["code"] != "E_VALIDATION" || env["path"] != e0["path"] || env["detail_code"] != e0["code"] {
			t.Fatalf("%s envelope %v vs errors[0] %v", name, env, e0)
		}
	}
	if vps["envelope"].(map[string]any)["path"] != "port" {
		t.Fatalf("vps path %v", vps["envelope"])
	}
	if n < 40 {
		t.Fatalf("only %d live replies checked", n)
	}
}

// One-time payloads: rotate / export success keep their exempt field
// byte-equal and get a plain {v, ok, code} envelope.
func TestEnvelopeOneTimePayloadsUnchanged(t *testing.T) {
	set := loadContracts(t)
	b := inboundBox(t)
	m := b.rotate("in_rv", "vless-reality")
	env := checkEnvelope(t, set, "inbound_rotate", m)
	if len(env) != 3 || m["one_time_client"] == nil {
		t.Fatalf("rotate envelope %v / one_time_client present %v", env, m["one_time_client"] != nil)
	}
	b.rotate("in_tj", "trojan")
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": inboundIntent()})
	ex, raw, rc := b.call("inbound_export", `{"listener_id":"rv"}`)
	if rc != 0 || ex["ok"] != true {
		t.Fatalf("export: %v", ex["code"])
	}
	b.noInCanary("inbound_export", raw)
	env = checkEnvelope(t, set, "inbound_export", ex)
	if len(env) != 3 {
		t.Fatalf("export envelope %v", env)
	}
	// the exempt payload is the same bytes with or without the envelope key
	plain := map[string]any{}
	for k, v := range ex {
		if k != "envelope" {
			plain[k] = v
		}
	}
	a, _ := json.Marshal(plain["export_bundle"])
	c, _ := json.Marshal(ex["export_bundle"])
	if string(a) != string(c) {
		t.Fatalf("export_bundle changed")
	}
}

// Unit: the replacement bodies produced outside the normal paths.
func TestEnvelopeSpecialBodies(t *testing.T) {
	set := loadContracts(t)
	cases := []struct {
		name string
		body map[string]any
		code string
		dc   string
	}{
		{"guard failure", map[string]any{"ok": false, "code": codeInternal, "error": codeInternal, "method": "intent_get"}, "E_INTERNAL", ""},
		{"rate limit", map[string]any{"ok": false, "method": "task_start_probe", "error": "E_RATE_LIMIT", "code": "E_RATE_LIMIT", "retry_after_s": 12}, "E_RATE_LIMIT", ""},
		{"stale reason", map[string]any{"ok": false, "code": "E_STALE", "reason": "stale_generation"}, "E_STALE", "stale_generation"},
		{"vps field error", map[string]any{"ok": false, "error": codeValidation, "code": codeValidation,
			"errors": []vault.FieldError{{Path: "port", Code: vault.CodeRange}}}, "E_VALIDATION", "range"},
		{"cfg field error ([]any)", map[string]any{"ok": false, "code": codeValidation, "error": codeValidation,
			"errors": []any{map[string]any{"path": "general.ipv6", "code": "type"}}}, "E_VALIDATION", "type"},
		{"business detail", map[string]any{"ok": false, "error": "E_BUSY", "detail": "another task is active"}, "E_BUSY", "task_busy"},
		{"unmapped detail", map[string]any{"ok": false, "error": "E_USAGE", "detail": "something new"}, "E_USAGE", ""},
	}
	for _, c := range cases {
		env := envelopeOf(c.body)
		if msg := set.validate("envelope.schema.json", map[string]any{"$ref": "#/$defs/plain_envelope"}, toAny(env), "$"); msg != "" {
			t.Fatalf("%s: %s", c.name, msg)
		}
		if env["code"] != c.code || (c.dc == "" && env["detail_code"] != nil) || (c.dc != "" && env["detail_code"] != c.dc) {
			t.Fatalf("%s: envelope %v", c.name, env)
		}
	}
	if p := envelopeOf(cases[3].body)["path"]; p != "port" {
		t.Fatalf("vps path %v", p)
	}
	if p := envelopeOf(cases[4].body)["path"]; p != "general.ipv6" {
		t.Fatalf("cfg path %v", p)
	}
	// planted unknown state value drops data entirely (never "unknown")
	st := map[string]any{"ok": true, "method": "status",
		"config": map[string]any{"state": "已配置", "loaded_state": "已加载"}, "runtime": map[string]any{"state": "新状态"},
		"memory": map[string]any{"state": "已加载"}, "oom": map[string]any{"state": "未知"}, "tx": map[string]any{"state": "未知"}}
	if e := envelopeOf(st); e["data"] != nil {
		t.Fatalf("unknown state mapped: %v", e["data"])
	}
	st["runtime"] = map[string]any{"state": "运行中"}
	if e := envelopeOf(st); e["data"] == nil {
		t.Fatalf("known states dropped data")
	}
	// no "ok" key (list) -> no envelope; the validator rejects extra keys / unknown codes / unknown states
	l := map[string]any{"status": map[string]any{}}
	addEnvelope(l)
	if _, has := l["envelope"]; has {
		t.Fatalf("list got an envelope")
	}
	bad := []map[string]any{
		{"v": 1.0, "ok": true, "code": "ok", "extra": 1.0},
		{"v": 1.0, "ok": false, "code": "E_NEW"},
		{"v": 1.0, "ok": false, "code": "E_BUSY", "detail_code": "brand_new"},
	}
	for i, e := range bad {
		if set.validate("envelope.schema.json", map[string]any{"$ref": "#/$defs/plain_envelope"}, any(e), "$") == "" {
			t.Fatalf("bad envelope %d accepted", i)
		}
	}
	if set.validate("envelope.schema.json", map[string]any{"$ref": "#/$defs/status_envelope"},
		any(map[string]any{"v": 1.0, "ok": true, "code": "ok", "data": map[string]any{"states": map[string]any{
			"config": "configured", "config_loaded": "loaded", "runtime": "dancing", "memory": "loaded", "oom": "unknown", "tx": "unknown"}}}), "$") == "" {
		t.Fatalf("unknown state accepted by schema")
	}
}

func toAny(m map[string]any) any {
	b, _ := json.Marshal(m)
	var v any
	json.Unmarshal(b, &v)
	return v
}
