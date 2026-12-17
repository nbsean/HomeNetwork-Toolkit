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

var specSet = cfgMethods["secret_set"].params

func params(t *testing.T, in string, spec map[string]paramSpec) (map[string]any, bool) {
	t.Helper()
	return readCfgParams(strings.NewReader(in), spec)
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
		if _, ok := params(t, in, specSet); ok {
			t.Errorf("accepted %s", in)
		}
	}
	set := cfgMethods["intent_set"].params
	for _, in := range []string{`{"base_revision":"1","intent":{}}`, `{"base_revision":1.5,"intent":{}}`,
		`{"base_revision":1,"intent":[]}`, `{"intent":{}}`, `{"base_revision":1e400,"intent":{}}`} {
		if _, ok := params(t, in, set); ok {
			t.Errorf("intent_set accepted %s", in)
		}
	}
	for _, in := range []string{`{"x":1}`, `{"ubus_rpc_session":5}`} {
		if _, ok := params(t, in, cfgMethods["intent_get"].params); ok {
			t.Errorf("intent_get accepted %s", in)
		}
	}
}

func TestCfgParamsRejectOversizeInput(t *testing.T) {
	in := `{"ref":"a","type":"url","value":"` + strings.Repeat("x", maxCfgInput) + `"}`
	if _, ok := params(t, in, specSet); ok {
		t.Fatal("input above 64 KiB accepted")
	}
}

func TestCfgParamsStripStringSessionOnly(t *testing.T) {
	p, ok := params(t, `{"ubus_rpc_session":"CANARYSESSION","ref":"a","type":"url"}`, specSet)
	if !ok || len(p) != 2 || p["ref"] != "a" {
		t.Fatalf("session strip: %v %v", ok, p)
	}
	for _, in := range []string{"", " ", "null", "{}", `{"ubus_rpc_session":"s"}`} {
		if p, ok := params(t, in, cfgMethods["secret_list"].params); !ok || len(p) != 0 {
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
	for name, m := range cfgMethods {
		s, ok := sig[name].(map[string]any)
		if !ok || len(s) != len(m.params) {
			t.Fatalf("%s signature does not match its whitelist", name)
		}
		for k := range m.params {
			if _, ok := s[k]; !ok {
				t.Fatalf("%s: %s missing from signature", name, k)
			}
		}
	}
	for _, name := range []string{"intent_get", "secret_list"} {
		if cfgMethods[name].write {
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
	for _, table := range cfgTables {
		for name, spec := range table {
			if _, exists := list[name]; exists {
				t.Fatalf("duplicate rpcd method %s", name)
			}
			found, ok := lookupCfg(name)
			if !ok || found.run == nil || spec.write != found.write {
				t.Fatalf("method not dispatchable: %s", name)
			}
		}
		addCfgSignatures(list, table)
	}
}
