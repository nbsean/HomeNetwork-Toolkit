//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// v1.4 S1 P2: the client contract in contracts/ (repository root) against
// the real backend. Test-only: nothing here is linked into the router
// binary. The schemas use a closed JSON Schema subset (README there):
// type / const / enum / required / properties / additionalProperties /
// items / $ref, plus annotations. schemaKeys lists every keyword this
// validator understands; any other keyword fails the test so a schema can
// never claim more than is checked.

var schemaKeys = map[string]bool{
	"$schema": true, "$id": true, "$comment": true, "$defs": true, "title": true, "description": true,
	"x-contract-version": true, "type": true, "const": true, "enum": true, "required": true,
	"properties": true, "additionalProperties": true, "items": true, "$ref": true,
}

func contractsDir() string { return filepath.Join("..", "..", "contracts") }

type schemaSet map[string]map[string]any

func loadContracts(t *testing.T) schemaSet {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(contractsDir(), "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("contracts/*.json not found: %v", err)
	}
	set := schemaSet{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", filepath.Base(f), err)
		}
		set[filepath.Base(f)] = doc
	}
	return set
}

// resolve follows a $ref ("file.json", "#/$defs/x", "file.json#/$defs/x").
func (s schemaSet) resolve(cur, ref string) (string, map[string]any, error) {
	file, frag, _ := strings.Cut(ref, "#")
	if file == "" {
		file = cur
	}
	node, ok := s[file]
	if !ok {
		return "", nil, fmt.Errorf("$ref %q: no such contract file", ref)
	}
	for _, part := range strings.Split(strings.Trim(frag, "/"), "/") {
		if part == "" {
			continue
		}
		next, ok := node[part].(map[string]any)
		if !ok {
			return "", nil, fmt.Errorf("$ref %q: missing %s", ref, part)
		}
		node = next
	}
	return file, node, nil
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if x == float64(int64(x)) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func typeOK(want any, v any) bool {
	got := jsonType(v)
	names := []any{want}
	if l, ok := want.([]any); ok {
		names = l
	}
	for _, n := range names {
		if n == got || (n == "number" && got == "integer") {
			return true
		}
	}
	return false
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// validate returns the first violation as "path: reason", or "".
func (s schemaSet) validate(file string, sch map[string]any, v any, path string) string {
	for k := range sch {
		if !schemaKeys[k] {
			return fmt.Sprintf("%s: unsupported schema keyword %q in %s", path, k, file)
		}
	}
	if ref, ok := sch["$ref"].(string); ok {
		f, target, err := s.resolve(file, ref)
		if err != nil {
			return path + ": " + err.Error()
		}
		if msg := s.validate(f, target, v, path); msg != "" {
			return msg
		}
	}
	if want, ok := sch["type"]; ok && !typeOK(want, v) {
		return fmt.Sprintf("%s: type %s, want %v", path, jsonType(v), want)
	}
	if c, ok := sch["const"]; ok && !sameJSON(c, v) {
		return fmt.Sprintf("%s: want const %v", path, c)
	}
	if e, ok := sch["enum"].([]any); ok {
		hit := false
		for _, x := range e {
			hit = hit || sameJSON(x, v)
		}
		if !hit {
			return fmt.Sprintf("%s: value %v not in enum", path, v)
		}
	}
	if obj, ok := v.(map[string]any); ok {
		for _, r := range asList(sch["required"]) {
			if _, has := obj[r.(string)]; !has {
				return fmt.Sprintf("%s: missing required %q", path, r)
			}
		}
		props, _ := sch["properties"].(map[string]any)
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if ps, ok := props[k].(map[string]any); ok {
				if msg := s.validate(file, ps, obj[k], path+"."+k); msg != "" {
					return msg
				}
				continue
			}
			switch ap := sch["additionalProperties"].(type) {
			case bool:
				if !ap {
					return fmt.Sprintf("%s: unexpected key %q", path, k)
				}
			case map[string]any:
				if msg := s.validate(file, ap, obj[k], path+"."+k); msg != "" {
					return msg
				}
			}
		}
	}
	if arr, ok := v.([]any); ok {
		if is, ok := sch["items"].(map[string]any); ok {
			for i, x := range arr {
				if msg := s.validate(file, is, x, fmt.Sprintf("%s[%d]", path, i)); msg != "" {
					return msg
				}
			}
		}
	}
	return ""
}

func asList(v any) []any { l, _ := v.([]any); return l }

func (s schemaSet) check(file string, v any) string {
	return s.validate(file, s[file], v, "$")
}

// bodySchema picks the schema for one reply body; "" = no contract schema
// for that method (snapshots, audit, secret_list, nezha_status: not part of
// the Stage 1 contract set).
func bodySchema(method string, body map[string]any) string {
	if body["ok"] == false {
		return "error.schema.json"
	}
	switch method {
	case "status", "intent_get", "audit_v4", "render_report", "task_status":
		return method + ".schema.json"
	}
	if strings.HasPrefix(method, "task_start_") {
		return "task_accepted.schema.json"
	}
	return ""
}

func TestContractsVersionAndDialect(t *testing.T) {
	set := loadContracts(t)
	want := []string{"acl-groups.json", "audit_v4.schema.json", "capabilities.schema.json", "envelope.schema.json",
		"error.schema.json", "intent_get.schema.json", "render_report.schema.json", "status.schema.json",
		"task_accepted.schema.json", "task_status.schema.json", "uci-homenet_web.json"}
	var got []string
	for f := range set {
		got = append(got, f)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("contracts/*.json = %v", got)
	}
	for f, doc := range set {
		if doc["x-contract-version"] != float64(contractMax) {
			t.Fatalf("%s: x-contract-version %v, contract_max %d", f, doc["x-contract-version"], contractMax)
		}
		if strings.HasSuffix(f, ".schema.json") && doc["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
			t.Fatalf("%s: $schema %v", f, doc["$schema"])
		}
	}
	// the validator rejects what it must reject
	bad := []struct {
		file string
		v    string
	}{
		{"status.schema.json", `{"ok":true,"method":"status","schema_version":1}`},
		{"status.schema.json", `{"ok":true,"method":"status","schema_version":1,"config":{"present":true,"state":"x"},"runtime":{"state":"x"},"memory":{"state":"x"},"oom":{"state":"x"},"tx":{},"uci":{},"warnings":[],"contract":3}`},
		{"audit_v4.schema.json", `{"ok":true,"method":"audit_v4","mode":"v4","pass":true,"intent_drift":false,"generation_id":null,"findings":[{"code":"x","severity":"odd","path":""}],"summary":{"fail":0,"warn":0,"info":0}}`},
		{"task_status.schema.json", `{"ok":true,"method":"task_status","task_id":"t","action":"sync","state":"done","log_tail":[]}`},
		{"error.schema.json", `{"ok":false,"error":"E_NEW_UNLISTED"}`},
		{"capabilities.schema.json", `{"acme":"yes","ca_fingerprint":true,"ca_fingerprint_protocols":[],"network_preset":true,"probe_scope":true,"vps_cleanup":true,"vps_protocols":[]}`},
		// §20 envelope: an outcome code outside the closed set, a state code
		// outside the state set and an unknown failure cause must all fail.
		{"envelope.schema.json", `{"ok":true,"code":"OK"}`},
		{"envelope.schema.json", `{"ok":true,"code":"status_ok","data":{"states":{"runtime":"up"}}}`},
		{"envelope.schema.json", `{"ok":false,"code":"E_BUSY","detail_code":"busy"}`},
		{"envelope.schema.json", `{"code":"status_ok"}`},
	}
	for i, c := range bad {
		var v any
		json.Unmarshal([]byte(c.v), &v)
		if set.check(c.file, v) == "" {
			t.Fatalf("bad case %d (%s) passed", i, c.file)
		}
	}
	if msg := set.validate("x", map[string]any{"minimum": 1.0}, 2.0, "$"); !strings.Contains(msg, "unsupported schema keyword") {
		t.Fatalf("unsupported keyword accepted: %q", msg)
	}
}

// TestContractsMatchCompatGoldens: every recorded v1 / v2 reply body fits
// its schema (the v1 bodies predate contract_max / capabilities, which the
// schemas therefore keep optional).
func TestContractsMatchCompatGoldens(t *testing.T) {
	set := loadContracts(t)
	n := 0
	for _, g := range []string{"v1-compat.golden.json", "v2-compat.golden.json"} {
		raw, err := os.ReadFile(filepath.Join("testdata", g))
		if err != nil {
			t.Fatal(err)
		}
		var calls map[string]any
		if err := json.Unmarshal(raw, &calls); err != nil {
			t.Fatal(err)
		}
		for k, c := range calls {
			if k == "list" {
				continue
			}
			body, ok := c.(map[string]any)["body"].(map[string]any)
			if !ok {
				t.Fatalf("%s %s: body is not an object", g, k)
			}
			method, _ := body["method"].(string)
			sch := bodySchema(method, body)
			if sch == "" {
				continue
			}
			if msg := set.check(sch, body); msg != "" {
				t.Fatalf("%s %s vs %s: %s", g, k, sch, msg)
			}
			n++
		}
	}
	if n < 70 {
		t.Fatalf("only %d golden bodies validated", n)
	}
}

// TestContractsMatchLiveRPCD: the current backend, through the real
// `__rpcd call` path: every reply of the v2 call set, the recorded task
// records, a live accepted task and its final status, an ok:true
// render_report on a staged generation, and the status / intent_get
// Contract v3 keys (required on a live backend).
func TestContractsMatchLiveRPCD(t *testing.T) {
	set := loadContracts(t)
	b := nzBox(t)
	b.env = append(b.env, "HOMENET_ENVCHECK_CACHE="+filepath.Join(b.root, "envcache", "env.json"))
	stage := filepath.Join(b.root, "staging")
	b.env = append(b.env, "STAGING_DIR="+stage)
	writeV2Records(t, b.run)
	// envelopeMethods are the replies that must carry the §20 envelope; every
	// envelope that is present is validated for every call.
	envelopeMethods := map[string]bool{"status": true, "intent_get": true, "audit_v4": true,
		"render_report": true, "task_status": true, "task_start_probe": true}
	check := func(method, in string) map[string]any {
		t.Helper()
		m, _, _ := b.call(method, in)
		if env, has := m["envelope"]; has {
			if msg := set.check("envelope.schema.json", any(env)); msg != "" {
				t.Fatalf("%s.envelope: %s (%v)", method, msg, env)
			}
		} else if envelopeMethods[method] && m["ok"] == true {
			t.Fatalf("%s: envelope missing", method)
		}
		sch := bodySchema(method, m)
		if sch == "" {
			return m
		}
		if msg := set.check(sch, any(m)); msg != "" {
			t.Fatalf("%s vs %s: %s", method, sch, msg)
		}
		return m
	}
	for _, c := range v2Calls() {
		check(c[0], c[1])
	}
	st := check("status", "")
	ig := check("intent_get", "")
	for name, m := range map[string]map[string]any{"status": st, "intent_get": ig} {
		if m["contract"] != float64(contractVersion) || m["contract_max"] != float64(contractMax) {
			t.Fatalf("%s: contract %v / %v", name, m["contract"], m["contract_max"])
		}
		if msg := set.check("capabilities.schema.json", m["capabilities"]); msg != "" {
			t.Fatalf("%s.capabilities: %s", name, msg)
		}
	}
	// §20: the envelope is announced, and each state code is the machine
	// form of the legacy Chinese string in the same reply (the envelope can
	// never disagree with it). Fixture-independent: only the mapping is
	// checked, not which state the fixture happens to be in.
	caps, _ := st["capabilities"].(map[string]any)
	if caps["envelope_v3"] != true {
		t.Fatalf("status.capabilities.envelope_v3 = %v", caps["envelope_v3"])
	}
	env, _ := st["envelope"].(map[string]any)
	data, _ := env["data"].(map[string]any)
	states, _ := data["states"].(map[string]any)
	zhToCode := map[string]string{"运行中": "running", "未运行": "not_running", "失败": "failed", "未知": "unknown",
		"已配置": "configured", "未配置": "not_configured", "已加载": "loaded", "未加载": "not_loaded"}
	for block, key := range map[string]string{"runtime": "runtime", "config": "config", "memory": "memory",
		"oom": "oom", "tx": "tx", "config_loaded": "config"} {
		obj, _ := st[key].(map[string]any)
		zh, _ := obj["state"].(string)
		if key == "config" && block == "config_loaded" {
			zh, _ = obj["loaded_state"].(string)
		}
		want, known := zhToCode[zh]
		if !known {
			t.Fatalf("status.%s.state has an unexpected legacy value %q", key, zh)
		}
		if states[block] != want {
			t.Fatalf("status.envelope.data.states.%s = %v, legacy %q wants %s", block, states[block], zh, want)
		}
	}
	// the audit keeps its Chinese state values and carries the same codes
	au := check("audit", "")
	auEnv, _ := au["envelope"].(map[string]any)
	auStates, _ := auEnv["data"].(map[string]any)["states"].(map[string]any)
	if rs, _ := au["rule_sets"].(map[string]any); auStates["rule_sets"] != zhToCode[rs["state"].(string)] {
		t.Fatalf("audit.envelope.data.states.rule_sets = %v, legacy %v", auStates["rule_sets"], rs["state"])
	}
	if ports, _ := au["ports"].(map[string]any); auStates["ports"] != "unknown" || ports["listening"] != "未知" {
		t.Fatalf("audit ports state: envelope %v legacy %v", auStates["ports"], ports["listening"])
	}
	// a live accepted task and its final status
	acc := check("task_start_rollback", `{"snapshot":"openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz"}`)
	if acc["ok"] != true {
		t.Fatalf("rollback not accepted: %v", acc["error"])
	}
	fin := b.waitFinal(acc["task_id"].(string))
	if msg := set.check("task_status.schema.json", any(fin)); msg != "" {
		t.Fatalf("final task_status: %s", msg)
	}
	// render_report ok:true on a staged generation of the nzBox intent
	md := compiler.DetectMode(b.etc)
	if !md.V4() {
		t.Fatalf("nzBox intent mode %s", md.Kind)
	}
	skel, err := os.ReadFile(filepath.Join("..", "..", "openclash", compiler.SkeletonName))
	if err != nil {
		t.Fatal(err)
	}
	v, err := compiler.Compile(md, skel)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if _, err := compiler.Stage(compiler.StagingDir(stage), v); err != nil {
		t.Fatal(err)
	}
	rep := check("render_report", "")
	if rep["ok"] != true || rep["generation_id"] == nil {
		t.Fatalf("render_report: ok=%v error=%v", rep["ok"], rep["error"])
	}
}

// TestContractsACLGroupsMatchRegisteredMethods: contracts/acl-groups.json
// lists exactly the methods `__rpcd list` registers, each in one group.
func TestContractsACLGroupsMatchRegisteredMethods(t *testing.T) {
	set := loadContracts(t)
	b := newCfgBox(t)
	out, err := exec0list(t, b)
	if err != nil {
		t.Fatal(err)
	}
	var list map[string]any
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatal(err)
	}
	groups, _ := set["acl-groups.json"]["groups"].(map[string]any)
	seen := map[string]string{}
	for g, spec := range groups {
		for _, m := range asList(spec.(map[string]any)["methods"]) {
			if prev, dup := seen[m.(string)]; dup {
				t.Fatalf("%s in %s and %s", m, prev, g)
			}
			seen[m.(string)] = g
		}
	}
	if len(seen) != len(list) || len(seen) != 23 {
		t.Fatalf("acl-groups %d methods, backend lists %d", len(seen), len(list))
	}
	for m := range list {
		if _, ok := seen[m]; !ok {
			t.Fatalf("registered method %s has no ACL group", m)
		}
	}
}
