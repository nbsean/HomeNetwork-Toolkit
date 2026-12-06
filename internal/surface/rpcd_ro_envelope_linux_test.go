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

// Contract 3 envelope tests (v2.0.0): every reply carries the mandatory
// envelope; no body carries the removed free-text error / detail / reason
// fields; every detail_code and state is a schema enum value.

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

func inEnum(set []string, s string) bool {
	i := sort.SearchStrings(set, s)
	return i < len(set) && set[i] == s
}

func vaultFieldCodes() []string {
	return []string{vault.CodeConflict, vault.CodeCount, vault.CodeDuplicate, vault.CodeEnum, vault.CodePattern, vault.CodeRange,
		vault.CodeRefMissing, vault.CodeRefType, vault.CodeRequired, vault.CodeSensitive, vault.CodeType, vault.CodeUnknownKey}
}

// The schema enums agree with the code tables: envelope code == error enum
// + "ok"; every vault field code is a detail_code; unknown ones never pass.
func TestEnvelopeSchemaTables(t *testing.T) {
	set := loadContracts(t)
	dcs := schemaEnum(t, set, "detail_code")
	for _, c := range vaultFieldCodes() {
		if !vaultFieldCode(c) || !inEnum(dcs, c) {
			t.Fatalf("vault code %q not passed through / not in schema", c)
		}
	}
	if vaultFieldCode("brand_new_code") || vaultFieldCode("") { // planted
		t.Fatal("unlisted field code passed through")
	}
	if e := envelopeOf(map[string]any{"ok": false, "code": "E_VALIDATION", "errors": []any{map[string]any{"path": "x", "code": "brand_new_code"}}}); e["detail_code"] != nil || e["path"] != "x" {
		t.Fatalf("unlisted field code envelope %v", e)
	}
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

// Source coverage (go/ast): runtime status builders hold no non-ASCII
// literal; every detail handed to emitError / emitBusiness or returned by
// checkStartParams / checkGenerationEntry is a schema detail_code. No body
// literal uses the removed keys "error", "detail", "reason" (the
// task / nezha result "reason" fields are ASCII result codes, not free text).
func TestEnvelopeSourceCoverage(t *testing.T) {
	set := loadContracts(t)
	dcs := schemaEnum(t, set, "detail_code")
	fset := token.NewFileSet()
	lit := func(e ast.Expr) (string, bool) {
		b, ok := e.(*ast.BasicLit)
		if !ok || b.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(b.Value)
		return s, err == nil
	}
	for _, f := range []string{"runtime.go", "snapshots.go"} {
		file, err := parser.ParseFile(fset, filepath.Join("..", "runtime", f), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if e, ok := n.(ast.Expr); ok {
				if s, ok := lit(e); ok && !isASCII(s) {
					t.Errorf("runtime/%s: non-ASCII literal %q", f, s)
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
					if s, ok := lit(x.Args[2]); ok && !inEnum(dcs, s) {
						t.Errorf("%s: emit detail %q is not a schema detail_code", f, s)
					}
				}
			case *ast.KeyValueExpr:
				if k, ok := lit(x.Key); ok && (k == "error" || k == "detail") {
					t.Errorf("%s: removed contract-2 key %q in a body literal", f, k)
				}
			case *ast.FuncDecl:
				if x.Name.Name == "checkStartParams" || x.Name.Name == "checkGenerationEntry" {
					ast.Inspect(x, func(m ast.Node) bool {
						if r, ok := m.(*ast.ReturnStmt); ok && len(r.Results) > 0 {
							last := r.Results[len(r.Results)-1]
							if s, ok := lit(last); ok && s != "" && !inEnum(dcs, s) {
								t.Errorf("%s %s: returned detail %q is not a schema detail_code", f, x.Name.Name, s)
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

// checkEnvelope validates one live reply's envelope strictly and checks it
// against the body.
func checkEnvelope(t *testing.T, set schemaSet, method string, m map[string]any) map[string]any {
	t.Helper()
	env, ok := m["envelope"].(map[string]any)
	if !ok {
		t.Fatalf("%s: no envelope in reply", method)
	}
	if msg := set.validate("envelope.schema.json", map[string]any{"$ref": "#/$defs/plain_envelope"}, env, "$"); msg != "" {
		t.Fatalf("%s envelope: %s", method, msg)
	}
	for _, k := range []string{"error", "detail"} {
		if _, has := m[k]; has {
			t.Fatalf("%s: contract-2 key %q still in the body", method, k)
		}
	}
	if env["ok"] != m["ok"] {
		t.Fatalf("%s: envelope.ok %v body.ok %v", method, env["ok"], m["ok"])
	}
	if m["ok"] == true {
		if env["code"] != "ok" {
			t.Fatalf("%s: ok reply with code %v", method, env["code"])
		}
		return env
	}
	if env["code"] != m["code"] {
		t.Fatalf("%s: envelope.code %v, body code %v", method, env["code"], m["code"])
	}
	if dc, has := m["detail_code"]; has && env["detail_code"] != dc {
		t.Fatalf("%s: envelope.detail_code %v, body %v", method, env["detail_code"], dc)
	}
	if errs := asList(m["errors"]); len(errs) > 0 {
		if p, _ := errs[0].(map[string]any)["path"].(string); p != "" && env["path"] != p {
			t.Fatalf("%s: envelope.path %v, errors[0].path %q", method, env["path"], p)
		}
	}
	return env
}

// Every reply of the call set + status / snapshots / secret_list /
// nezha_status / intent_get / audit_v4 + an E_VALIDATION from a VPS field
// error and from a cfg method; the removed audit RPC is unsupported.
func TestEnvelopeLiveRepliesStrict(t *testing.T) {
	set := loadContracts(t)
	states := schemaEnum(t, set, "state")
	b := nzBox(t)
	b.env = append(b.env, "HOMENET_ENVCHECK_CACHE="+filepath.Join(b.root, "envcache", "env.json"))
	writeTaskRecords(t, b.run)
	n := 0
	call := func(method, in string) map[string]any {
		t.Helper()
		m, _, _ := b.call(method, in)
		checkEnvelope(t, set, method, m)
		n++
		return m
	}
	for _, c := range callSet() {
		call(c[0], c[1])
	}
	for _, mth := range []string{"status", "snapshots", "secret_list", "nezha_status", "intent_get", "audit_v4"} {
		call(mth, "")
	}
	st := call("status", "")
	for _, k := range [][2]string{{"config", "state"}, {"config", "loaded_state"}, {"runtime", "state"}, {"memory", "state"}, {"oom", "state"}, {"tx", "state"}} {
		v, _ := st[k[0]].(map[string]any)[k[1]].(string)
		if !inEnum(states, v) {
			t.Fatalf("status %s.%s = %q, not a state code", k[0], k[1], v)
		}
	}
	if st["contract"] != float64(3) || st["contract_max"] != float64(3) {
		t.Fatalf("status contract %v / %v", st["contract"], st["contract_max"])
	}
	if caps, _ := st["capabilities"].(map[string]any); caps["envelope_v3"] != nil {
		t.Fatalf("capabilities still announce envelope_v3")
	}
	au := call("audit", "")
	if au["ok"] != false || au["code"] != "E_USAGE" || au["detail_code"] != "unsupported_method" {
		t.Fatalf("removed audit RPC must be unsupported: %v", au)
	}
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
		if m["ok"] != false || m["code"] != "E_VALIDATION" || len(errs) == 0 {
			t.Fatalf("%s: expected E_VALIDATION with errors, got %v / %v", name, m["code"], m["errors"])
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

// One-time payloads: rotate / export success keep their exempt field and
// get a plain {v, ok, code} envelope.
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
	if env = checkEnvelope(t, set, "inbound_export", ex); len(env) != 3 {
		t.Fatalf("export envelope %v", env)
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
		{"guard failure", map[string]any{"ok": false, "code": codeInternal, "method": "intent_get"}, "E_INTERNAL", ""},
		{"rate limit", map[string]any{"ok": false, "method": "task_start_probe", "code": "E_RATE_LIMIT", "retry_after_s": 12}, "E_RATE_LIMIT", ""},
		{"stale", map[string]any{"ok": false, "code": "E_STALE", "detail_code": "stale_generation"}, "E_STALE", "stale_generation"},
		{"vps field error", map[string]any{"ok": false, "code": codeValidation,
			"errors": []vault.FieldError{{Path: "port", Code: vault.CodeRange}}}, "E_VALIDATION", "range"},
		{"cfg field error ([]any)", map[string]any{"ok": false, "code": codeValidation,
			"errors": []any{map[string]any{"path": "general.ipv6", "code": "type"}}}, "E_VALIDATION", "type"},
		{"business", map[string]any{"ok": false, "code": "E_BUSY", "detail_code": "task_busy"}, "E_BUSY", "task_busy"},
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
	l := map[string]any{"status": map[string]any{}}
	addEnvelope(l)
	if _, has := l["envelope"]; has {
		t.Fatalf("list got an envelope")
	}
	bad := []map[string]any{
		{"v": 1.0, "ok": true, "code": "ok", "extra": 1.0},
		{"v": 1.0, "ok": false, "code": "E_NEW"},
		{"v": 1.0, "ok": false, "code": "E_BUSY", "detail_code": "brand_new"},
		{"v": 1.0, "ok": true, "code": "ok", "data": map[string]any{}},
	}
	for i, e := range bad {
		if set.validate("envelope.schema.json", map[string]any{"$ref": "#/$defs/plain_envelope"}, any(e), "$") == "" {
			t.Fatalf("bad envelope %d accepted", i)
		}
	}
}

func toAny(m map[string]any) any {
	b, _ := json.Marshal(m)
	var v any
	json.Unmarshal(b, &v)
	return v
}
