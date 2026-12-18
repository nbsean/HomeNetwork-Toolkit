package surface

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// In-process tests of the v4 configuration wrapper (all platforms). The
// Linux subprocess tests in rpcd_cfg_linux_test.go cover the full __rpcd
// path, the .cfg.lock and the session canary.

func mustCfgMethod(t *testing.T, name string) *cfgMethod {
	t.Helper()
	spec, ok := lookupCfg(name)
	if !ok {
		t.Fatalf("missing method %s", name)
	}
	return spec
}

func params(t *testing.T, in, method string) (map[string]any, bool) {
	t.Helper()
	return readCfgParams(strings.NewReader(in), mustCfgMethod(t, method).params)
}

func TestCfgParamsRejectInvalidInputs(t *testing.T) {
	bad := []string{
		`[]`, `"x"`, `1`, `{`, `{"ref":"a","type":"url"} {}`, `{"ref":1,"type":"url"}`, `{"ref":"a"}`,
		`{"ref":"a","type":"url","extra":"x"}`, `{"ref":"a","type":"url","fields":"x"}`,
		`{"ref":"a","type":"url","ubus_rpc_session":1}`, `{"ref":"a","type":"url","ubus_rpc_session":null}`,
		`{"ref":"a","type":"url","ubus_rpc_session":{}}`, `{"ref":"a","type":"url","ubus_foo":"x"}`,
		`{"ref":"a","type":"url","UBUS_RPC_SESSION":"x"}`,
	}
	for _, in := range bad {
		if _, ok := params(t, in, "secret_set"); ok {
			t.Errorf("accepted %s", in)
		}
	}
	for _, in := range []string{`{"base_revision":"1","intent":{}}`, `{"base_revision":1.5,"intent":{}}`,
		`{"base_revision":1,"intent":[]}`, `{"intent":{}}`, `{"base_revision":1e400,"intent":{}}`} {
		if _, ok := params(t, in, "intent_set"); ok {
			t.Errorf("intent_set accepted %s", in)
		}
	}
	for _, in := range []string{`{"x":1}`, `{"ubus_rpc_session":5}`} {
		if _, ok := params(t, in, "intent_get"); ok {
			t.Errorf("intent_get accepted %s", in)
		}
	}
}

func TestCfgParamsRejectOversizeInput(t *testing.T) {
	in := `{"ref":"a","type":"url","value":"` + strings.Repeat("x", maxCfgInput) + `"}`
	if _, ok := params(t, in, "secret_set"); ok {
		t.Fatal("input above 64 KiB accepted")
	}
}

func TestCfgParamsStripStringSessionOnly(t *testing.T) {
	p, ok := params(t, `{"ubus_rpc_session":"CANARYSESSION","ref":"a","type":"url"}`, "secret_set")
	if !ok || len(p) != 2 || p["ref"] != "a" {
		t.Fatalf("session strip: %v %v", ok, p)
	}
	for _, in := range []string{"", " ", "null", "{}", `{"ubus_rpc_session":"s"}`} {
		if p, ok := params(t, in, "secret_list"); !ok || len(p) != 0 {
			t.Errorf("empty input %q refused", in)
		}
	}
}

func TestCfgErrorEnvelopeShape(t *testing.T) {
	e := cfgErr(codeBusy)
	if e["ok"] != false || e["code"] != codeBusy || e["errors"] != nil {
		t.Fatalf("envelope %v", e)
	}
	v := cfgValidation(vault.ValidationErrors{{Path: "a", Code: vault.CodeRange}})
	if v["code"] != codeValidation || len(v["errors"].([]vault.FieldError)) != 1 {
		t.Fatalf("validation envelope %v", v)
	}
	many := make(vault.ValidationErrors, 100)
	if n := len(cfgValidation(many)["errors"].([]vault.FieldError)); n != 64 {
		t.Fatalf("errors not capped: %d", n)
	}
}

func TestCfgGuardRejectsCredentialLikeOutput(t *testing.T) {
	for _, leak := range []any{"https" + "://x.invalid", map[string]any{"password: x": 1}, []any{"nzp_CANARYxxxxxxxx"},
		"Bearer abc", "11111111-2222-4333-" + "8444-555555555555"} {
		if _, ok := guardOutput(map[string]any{"x": leak}); ok {
			t.Errorf("guard passed %v", leak)
		}
	}
	if _, ok := guardOutput(map[string]any{"ok": true, "n": 1, "list": []any{"plain", nil, true}}); !ok {
		t.Fatal("guard refused clean output")
	}
}

func TestCfgSignaturesCoverTheMethodTable(t *testing.T) {
	sig := map[string]any{}
	addCfgSignatures(sig, cfgMethods)
	if len(sig) != 6 || len(cfgMethods) != 6 {
		t.Fatalf("6 methods expected")
	}
	for _, m := range cfgMethods {
		s, ok := sig[m.name].(map[string]any)
		if !ok || len(s) != len(m.params) {
			t.Fatalf("%s signature does not match its whitelist", m.name)
		}
		for _, p := range m.params {
			if _, ok := s[p.name]; !ok {
				t.Fatalf("%s: %s missing from signature", m.name, p.name)
			}
		}
	}
	for _, name := range []string{"intent_get", "secret_list"} {
		if mustCfgMethod(t, name).write {
			t.Fatalf("%s must be read-only", name)
		}
	}
}

// cfgEnv points HOMENET_ETC at a fresh directory.
func cfgEnv(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "etc")
	t.Setenv("HOMENET_ETC", dir)
	return dir
}

func TestCfgReadMethodsWriteNothingWhenAbsent(t *testing.T) {
	dir := cfgEnv(t)
	g := runIntentGet(nil)
	if g["present"] != false || g["valid"] != true || g["revision"] != 0 || g["intent"] != nil || g["sha256_prefix"] != nil {
		t.Fatalf("absent intent_get: %v", g)
	}
	var caps, enums map[string]any
	if json.Unmarshal(g["capabilities"].(json.RawMessage), &caps) != nil || caps["protocols"] == nil ||
		json.Unmarshal(g["enums"].(json.RawMessage), &enums) != nil || enums["regions"] == nil || enums["node_modes"] == nil ||
		len(g["secrets_meta"].([]vault.Meta)) != 0 {
		t.Fatal("aggregates missing")
	}
	if l := runSecretList(nil); len(l["secrets"].([]vault.Meta)) != 0 {
		t.Fatal("secret_list not empty")
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("read methods created the configuration directory")
	}
}

func TestCfgReadMethodsRejectNewerSchema(t *testing.T) {
	dir := cfgEnv(t)
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, intent.FileName), []byte(`{"schema_version":2}`), 0o600)
	before, _ := os.ReadFile(filepath.Join(dir, intent.FileName))
	if g := runIntentGet(nil); g["code"] != codeSchemaUnsupported {
		t.Fatalf("intent_get: %v", g)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, intent.FileName)); string(after) != string(before) {
		t.Fatal("file changed")
	}
	os.WriteFile(filepath.Join(dir, intent.FileName), []byte(`{}`), 0o600)
	os.WriteFile(vault.Path(dir), []byte("schema_version: 9\nmeta:\n  salt: \"x\"\n"), 0o600)
	if l := runSecretList(nil); l["code"] != codeSchemaUnsupported {
		t.Fatalf("secret_list: %v", l)
	}
}

func TestCfgIntentGetReportsCorruptIntentWithoutContent(t *testing.T) {
	dir := cfgEnv(t)
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, intent.FileName), []byte(`{"x": "CANARY`), 0o600)
	g := runIntentGet(nil)
	b, _ := json.Marshal(g)
	if g["present"] != true || g["valid"] != false || strings.Contains(string(b), "CANARY") {
		t.Fatalf("corrupt intent: %s", b)
	}
}

func TestRPCRegistryHasNoCollisions(t *testing.T) {
	list := rpcdSignatures()
	addVPSSignatures(list)
	// The three read methods and three VPS methods have separate handlers.
	if len(list) != len(taskStartActions)+6 {
		t.Fatal("task method names overlap or a signature is missing")
	}
	for _, task := range taskStartActions {
		fields, ok := list[task.method].(map[string]any)
		if task.action == "" || task.method != "task_start_"+task.action || !ok || len(fields) != len(task.params) {
			t.Fatalf("inconsistent task declaration %s", task.method)
		}
		for _, name := range task.params {
			if fields[name] != "string" {
				t.Fatalf("%s.%s not advertised as a string", task.method, name)
			}
		}
	}
	for _, table := range cfgTables {
		for i := range table {
			spec := &table[i]
			if _, exists := list[spec.name]; exists || spec.name == "" {
				t.Fatalf("duplicate or empty rpcd method %q", spec.name)
			}
			list[spec.name] = true
			if found, ok := lookupCfg(spec.name); !ok || found != spec || found.run == nil {
				t.Fatalf("method not dispatchable: %s", spec.name)
			}
		}
	}
}

func TestCLIEnvelopeMatchesReadAndValidationResults(t *testing.T) {
	cfgEnv(t)
	for _, body := range []map[string]any{readIntentBody(), runSecretList(nil)} {
		if cliEnvelope(body) != 0 || body["ok"] != true || body["method"] != nil || body["capabilities"] != nil {
			t.Fatal("CLI read did not preserve its own success shape")
		}
		if e, ok := body["envelope"].(map[string]any); !ok || e["ok"] != true || e["code"] != "ok" {
			t.Fatal("CLI read envelope missing")
		}
	}
	body := cfgFieldError("intent", vault.CodeType)
	if cliEnvelope(body) != 1 || body["ok"] != false {
		t.Fatal("CLI validation did not fail")
	}
	e, ok := body["envelope"].(map[string]any)
	if !ok || e["ok"] != false || e["code"] != codeValidation || e["path"] != "intent" || e["detail_code"] != vault.CodeType {
		t.Fatal("CLI lost validation field details")
	}
}

func TestRPCParameterTables(t *testing.T) {
	check := func(method string, spec []paramSpec) {
		t.Helper()
		m := paramSignature(spec)
		if len(m) != len(spec) || m[""] != nil || m[rpcSessionKey] != nil {
			t.Fatalf("%s: duplicate, empty or reserved parameter", method)
		}
		for _, p := range spec {
			if p.kind == kindInt {
				m[p.name] = json.Number("0")
			}
		}
		if !validParams(m, spec) {
			t.Fatalf("%s rejected its declared parameter types", method)
		}
		for _, p := range spec {
			value := m[p.name]
			delete(m, p.name)
			if validParams(m, spec) == p.required {
				t.Fatalf("%s: incorrect handling of absent %s", method, p.name)
			}
			m[p.name] = nil
			if validParams(m, spec) {
				t.Fatalf("%s accepted null %s", method, p.name)
			}
			m[p.name] = value
		}
		m["unexpected"] = "x"
		if validParams(m, spec) {
			t.Fatalf("%s accepted an unknown parameter", method)
		}
	}
	for _, table := range cfgTables {
		for _, m := range table {
			check(m.name, m.params)
		}
	}
	check(vpsRenewMethod, vpsRenewParams)
	check(vpsDiscoverMethod, vpsDiscoverParams)
	check(vpsNodesMethod, vpsNodesParams)
}
