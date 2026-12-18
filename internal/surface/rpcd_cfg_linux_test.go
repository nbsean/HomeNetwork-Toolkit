//go:build linux

package surface

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Subprocess tests of the 5 v4 configuration methods through the real
// `__rpcd call` path (rpcBox from rpcd_task_linux_test.go). Credentials are
// synthetic; every one carries a CANARY marker that must never come back.

const (
	cfgCanaryURL   = "https" + "://sub.example.invalid/api?k=CANARYURL0001"
	cfgCanaryToken = "nzp_" + "CANARYTOKEN0002abcdef"
	cfgCanaryUUID  = "11111111-2222-4333-" + "8444-555555555555"
)

type cfgBox struct {
	*rpcBox
	etc string
}

func newCfgBox(t *testing.T) *cfgBox {
	b := newRPCBox(t)
	etc := filepath.Join(b.root, "etc")
	b.env = append(b.env, "HOMENET_ETC="+etc)
	return &cfgBox{rpcBox: b, etc: etc}
}

func js(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ok calls method and requires ok:true, returning the body.
func (b *cfgBox) ok(method string, in any) map[string]any {
	b.t.Helper()
	m, raw, rc := b.call(method, js(b.t, in))
	if rc != 0 || m["ok"] != true || m["method"] != method {
		b.t.Fatalf("%s: want ok, got code=%v errors=%v", method, m["code"], m["errors"])
	}
	assertNoCfgCanary(b.t, method, raw)
	return m
}

// fail calls method and requires the given code (code and error equal).
func (b *cfgBox) fail(method string, in string, code string) map[string]any {
	b.t.Helper()
	m, raw, rc := b.call(method, in)
	if rc != 0 || m["ok"] != false || m["code"] != code {
		b.t.Fatalf("%s keys=%s: want %s, got code=%v", method, paramKeys(in), code, m["code"])
	}
	assertNoCfgCanary(b.t, method, raw)
	return m
}

func assertNoCfgCanary(t *testing.T, where, s string) {
	t.Helper()
	for _, c := range []string{"CANARY", cfgCanaryUUID, "value\":", "198.51.100.7"} {
		if strings.Contains(s, c) {
			t.Fatalf("%s: response carries credential content (%d bytes)", where, len(s))
		}
	}
}

func (b *cfgBox) seed() {
	b.t.Helper()
	b.ok("secret_set", map[string]any{"ref": "sub_a", "type": "url", "value": cfgCanaryURL})
	b.ok("secret_set", map[string]any{"ref": "pat", "type": "token", "value": cfgCanaryToken})
	b.ok("secret_set", map[string]any{"ref": "node_a", "type": "node", "fields": map[string]any{
		"protocol": "vless-reality", "server": "198.51.100.7", "port": "443", "uuid": cfgCanaryUUID,
		"public_key": strings.Repeat("A", 43)}})
}

func minimalIntent() map[string]any {
	return map[string]any{
		"airports":   []any{map[string]any{"id": "s1", "role": "standard", "priority": 1, "subscription_ref": "sub_a"}},
		"self_nodes": []any{map[string]any{"id": "n1", "region": "HK", "node_ref": "node_a", "mode": "direct", "via": nil}},
		"nezha":      map[string]any{"pat_ref": "pat"},
	}
}

func TestCfgSubscriptionGuard(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	cred := filepath.Join(b.etc, "secrets.yaml")
	doc := filepath.Join(b.etc, "intent.json")
	before, _ := os.ReadFile(cred)
	config, _ := os.ReadFile(doc)
	req := map[string]any{"ref": "sub_a", "type": "url", "value": cfgCanaryURL + "2"}
	// Stale Web bundles and batch writes cannot sidestep the version check.
	b.fail("secret_set", js(t, req), "E_CONFLICT")
	b.fail("secret_batch", js(t, map[string]any{"items": []any{req}}), "E_CONFLICT")
	conflict := func(fields map[string]string) {
		t.Helper()
		req["fields"] = fields
		b.fail("secret_set", js(t, req), "E_CONFLICT")
	}
	conflict(map[string]string{"base": "1", "add": "s2"}) // freed in the draft only
	req["ref"] = "sub_b"
	conflict(map[string]string{"base": "1", "add": "s1"}) // same ID, different reference
	conflict(map[string]string{"base": "0", "add": "s2"})
	req["fields"] = map[string]string{"add": "s2"}
	b.fail("secret_set", js(t, req), "E_VALIDATION")
	if !platform.MatchesPrivateFile(cred, before) {
		t.Fatal("rejected add mutated vault")
	}
	add := map[string]string{"base": "1", "add": "s2"}
	req["fields"] = add
	b.ok("secret_set", req)
	req["value"] = cfgCanaryURL + "3"
	conflict(add) // another tab had the same free ID
	if data, _ := os.ReadFile(cred); !strings.Contains(string(data), "CANARYURL0001") || !strings.Contains(string(data), "CANARYURL00012") {
		t.Fatal("draft addition replaced the wrong source")
	}
	var fp string
	for _, item := range b.ok("secret_list", map[string]any{})["secrets"].([]any) {
		s := item.(map[string]any)
		if s["ref"] == "sub_a" {
			fp = s["fingerprint"].(string)
		}
	}
	req["ref"] = "sub_a"
	conflict(map[string]string{"base": "1", "replace": "s2", "match": fp})
	conflict(map[string]string{"base": "0", "replace": "s1", "match": fp})
	edit := map[string]string{"base": "1", "replace": "s1", "match": fp}
	req["fields"] = edit
	b.ok("secret_set", req)
	req["value"] = cfgCanaryURL + "4"
	conflict(edit)
	if data, _ := os.ReadFile(cred); !strings.Contains(string(data), "CANARYURL00013") || strings.Contains(string(data), "CANARYURL00014") || !platform.MatchesPrivateFile(doc, config) {
		t.Fatal("stale tab replaced the new source or edited the binding")
	}
}

func TestCfgSecretSetListAndIntentGetNeverEchoValues(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	raw, _ := os.ReadFile(filepath.Join(b.etc, "secrets.yaml"))
	if !strings.Contains(string(raw), "CANARYURL0001") {
		t.Fatal("value was not stored")
	}
	for _, p := range []string{b.etc, filepath.Join(b.etc, "secrets.yaml")} {
		fi, _ := os.Stat(p)
		if want := map[bool]os.FileMode{true: 0o700, false: 0o600}[fi.IsDir()]; fi.Mode().Perm() != want {
			t.Fatalf("%s mode %v", p, fi.Mode())
		}
	}
	l := b.ok("secret_list", map[string]any{})
	list := l["secrets"].([]any)
	if len(list) != 3 {
		t.Fatalf("secret_list: %d entries", len(list))
	}
	for _, it := range list {
		m := it.(map[string]any)
		if _, has := m["value"]; has || m["configured"] != true || len(m["fingerprint"].(string)) != 8 {
			t.Fatalf("meta shape %v", m)
		}
	}
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	g := b.ok("intent_get", map[string]any{})
	if g["present"] != true || g["valid"] != true || g["revision"] != float64(1) || len(g["sha256_prefix"].(string)) != 12 {
		t.Fatalf("intent_get: %v", g["errors"])
	}
	for _, k := range []string{"intent", "errors", "enums", "secrets_meta", "capabilities"} {
		if _, has := g[k]; !has {
			t.Fatalf("intent_get missing %s", k)
		}
	}
	for _, it := range g["secrets_meta"].([]any) {
		m := it.(map[string]any)
		if m["ref"] == "pat" && strings.Join(toStrings(m["in_use_by"]), ",") != "nezha.pat_ref" {
			t.Fatalf("in_use_by %v", m["in_use_by"])
		}
	}
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func TestCfgIntentSetConflictAndValidationRejected(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	b.fail("intent_set", js(t, map[string]any{"base_revision": 0, "intent": minimalIntent()}), "E_CONFLICT")
	b.fail("intent_set", js(t, map[string]any{"base_revision": 7, "intent": minimalIntent()}), "E_CONFLICT")
	bad := minimalIntent()
	bad["airports"].([]any)[0].(map[string]any)["filter"] = cfgCanaryURL
	bad["self_nodes"].([]any)[0].(map[string]any)["node_ref"] = "sub_a"
	bad["CANARY"] = 1
	m := b.fail("intent_set", js(t, map[string]any{"base_revision": 1, "intent": bad}), "E_VALIDATION")
	codes := map[string]bool{}
	for _, e := range m["errors"].([]any) {
		codes[e.(map[string]any)["code"].(string)] = true
	}
	for _, c := range []string{"sensitive", "ref_type", "unknown_key"} {
		if !codes[c] {
			t.Fatalf("missing finding %s: %v", c, codes)
		}
	}
	missing := minimalIntent()
	missing["airports"].([]any)[0].(map[string]any)["subscription_ref"] = "absent"
	b.fail("intent_set", js(t, map[string]any{"base_revision": 1, "intent": missing}), "E_VALIDATION")
	future := minimalIntent()
	future["schema_version"] = 2
	b.fail("intent_set", js(t, map[string]any{"base_revision": 1, "intent": future}), "E_SCHEMA_UNSUPPORTED")
	if same := b.ok("intent_set", map[string]any{"base_revision": 1, "intent": minimalIntent()}); same["revision"] != float64(1) {
		t.Fatal("identical document advanced revision")
	}
	changed := minimalIntent()
	changed["airports"].([]any)[0].(map[string]any)["label"] = "edited"
	b.ok("intent_set", map[string]any{"base_revision": 1, "intent": changed})
	b.fail("intent_set", js(t, map[string]any{"base_revision": 1, "intent": changed}), codeConflict)
	if g := b.ok("intent_get", map[string]any{}); g["revision"] != float64(2) {
		t.Fatalf("revision %v", g["revision"])
	}
}

func TestCfgSecretSetRejectsInboundCredAndInvalidValues(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := newCfgBox(t)
	b.fail("secret_set", `{"ref":"c1","type":"inbound_cred","fields":{"password":"CANARYx"}}`, "E_VALIDATION")
	b.fail("secret_set", `{"ref":"c1","type":"url","value":"http://CANARY.invalid"}`, "E_VALIDATION")
	b.fail("secret_set", `{"ref":"Bad-Ref","type":"url","value":"x"}`, "E_VALIDATION")
	b.fail("secret_set", `{"ref":"c1","type":"token","value":"nzp_CANARY"}`, "E_VALIDATION")
	b.fail("secret_set", `{"ref":"c1","type":"endpoint","fields":{"host":1}}`, "E_VALIDATION")
	b.fail("secret_set", `{"ref":"c1","type":"url","value":"x","note":"CANARY"}`, "E_INVALID_PARAM")
	b.fail("secret_set", `{"ref":"c1","type":"url","value":5}`, "E_INVALID_PARAM")
	if _, err := os.Lstat(b.etc); !os.IsNotExist(err) {
		t.Fatal("rejected writes must not create the configuration directory")
	}
	// A stored inbound credential is never replaced through secret_set.
	os.MkdirAll(b.etc, 0o700)
	salt := `"` + strings.Repeat("A", 43) + `="`
	os.WriteFile(filepath.Join(b.etc, "secrets.yaml"), []byte("schema_version: 1\nmeta:\n  salt: "+salt+
		"\nrefs:\n  c1:\n    type: \"inbound_cred\"\n    updated_at: \"t\"\n    fields:\n      password: \"CANARYpw\"\n"), 0o600)
	b.fail("secret_set", `{"ref":"c1","type":"url","value":"https://a.example.invalid/"}`, "E_VALIDATION")
	l := b.ok("secret_list", map[string]any{})
	if m := l["secrets"].([]any)[0].(map[string]any); m["type"] != "inbound_cred" {
		t.Fatalf("inbound_cred meta %v", m)
	}
}

func TestCfgSecretDeleteInUseAndMissingRejected(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	m := b.fail("secret_delete", `{"ref":"pat"}`, "E_IN_USE")
	if strings.Join(toStrings(m["in_use_by"]), ",") != "nezha.pat_ref" {
		t.Fatalf("in_use_by %v", m["in_use_by"])
	}
	b.fail("secret_delete", `{"ref":"absent"}`, "E_NOT_FOUND")
	b.fail("secret_delete", `{"ref":"Bad-Ref"}`, "E_VALIDATION")
	b.fail("secret_delete", `{}`, "E_INVALID_PARAM")
	// Changing the type of a referenced credential is refused too.
	b.fail("secret_set", js(t, map[string]any{"ref": "pat", "type": "url", "value": "https://a.example.invalid/"}), "E_IN_USE")
	b.ok("secret_set", map[string]any{"ref": "spare", "type": "url", "value": "https://a.example.invalid/"})
	if d := b.ok("secret_delete", map[string]any{"ref": "spare"}); d["deleted"] != "spare" {
		t.Fatalf("delete %v", d)
	}
}

func TestCfgWriteBusyWhenCfgLockHeld(t *testing.T) {
	b := newCfgBox(t)
	os.MkdirAll(b.etc, 0o700)
	f, err := platform.TryLockFileNoFollow(filepath.Join(b.etc, ".cfg.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b.fail("secret_set", `{"ref":"a","type":"url","value":"https://a.example.invalid/"}`, "E_BUSY")
	b.fail("intent_set", js(t, map[string]any{"base_revision": 0, "intent": minimalIntent()}), "E_BUSY")
	b.fail("secret_delete", `{"ref":"a"}`, "E_BUSY")
	b.ok("secret_list", map[string]any{}) // read methods never take the lock
	if _, err := os.Lstat(filepath.Join(b.etc, "secrets.yaml")); !os.IsNotExist(err) {
		t.Fatal("busy write touched secrets.yaml")
	}
}

func TestCfgSymlinkedFilesRejected(t *testing.T) {
	b := newCfgBox(t)
	os.MkdirAll(b.etc, 0o700)
	target := filepath.Join(b.root, "elsewhere")
	os.WriteFile(target, []byte("keep"), 0o600)
	if err := os.Symlink(target, filepath.Join(b.etc, "secrets.yaml")); err != nil {
		t.Fatal(err)
	}
	b.fail("secret_list", `{}`, "E_INTERNAL")
	b.fail("secret_set", `{"ref":"a","type":"url","value":"https://a.example.invalid/"}`, "E_INTERNAL")
	os.Remove(filepath.Join(b.etc, "secrets.yaml"))
	os.Remove(filepath.Join(b.etc, ".cfg.lock")) // left by the call above
	if err := os.Symlink(target, filepath.Join(b.etc, ".cfg.lock")); err != nil {
		t.Fatal(err)
	}
	b.fail("secret_set", `{"ref":"a","type":"url","value":"https://a.example.invalid/"}`, "E_INTERNAL")
	if raw, _ := os.ReadFile(target); string(raw) != "keep" {
		t.Fatal("symlink target modified")
	}
}

func TestCfgSessionStrippedAndNonStringRejected(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := newCfgBox(t)
	canary := sessionCanary(t)
	for _, method := range []string{"intent_get", "secret_list"} {
		m, raw, _ := b.call(method, withSession(t, canary, nil))
		if m["ok"] != true {
			t.Fatalf("%s with session refused", method)
		}
		assertNoCanary(t, method, raw, canary)
	}
	_, raw, _ := b.call("secret_set", withSession(t, canary, map[string]any{"ref": "a", "type": "url", "value": "https://a.example.invalid/"}))
	assertNoCanary(t, "secret_set", raw, canary)
	stored, _ := os.ReadFile(filepath.Join(b.etc, "secrets.yaml"))
	assertNoCanary(t, "secrets.yaml", string(stored), canary)
	for _, method := range []string{"intent_get", "secret_list", "intent_set", "secret_set", "secret_delete"} {
		for _, v := range []string{`1`, `null`, `{}`, `[]`, `true`} {
			b.fail(method, `{"ubus_rpc_session":`+v+`}`, "E_INVALID_PARAM")
		}
		b.fail(method, `{"ubus_foo":"x"}`, "E_INVALID_PARAM")
		b.fail(method, `[1]`, "E_INVALID_PARAM")
		b.fail(method, `{"a":`, "E_INVALID_PARAM")
		b.fail(method, `{"x":"`+strings.Repeat("y", 70<<10)+`"}`, "E_INVALID_PARAM")
	}
}

func TestCfgReadMethodsZeroWriteWhenEtcMissing(t *testing.T) {
	b := newCfgBox(t)
	g := b.ok("intent_get", map[string]any{})
	if g["present"] != false || g["intent"] != nil {
		t.Fatalf("absent: %v", g)
	}
	b.ok("secret_list", map[string]any{})
	if _, err := os.Lstat(b.etc); !os.IsNotExist(err) {
		t.Fatal("read methods created files")
	}
	// The earlier methods keep working with no /etc/homenet at all.
	for _, method := range []string{"status", "snapshots"} {
		if m, _, _ := b.call(method, "{}"); m["ok"] != true && m["code"] != "E_UNAVAILABLE" {
			t.Fatalf("%s regressed", method)
		}
	}
}

func TestCfgUnknownMethodStillUsage(t *testing.T) {
	b := newCfgBox(t)
	m, _, rc := b.call("intent_delete", "{}")
	if m["code"] != "E_USAGE" || rc != 1 {
		t.Fatalf("unknown method: %v rc=%d", m["code"], rc)
	}
}
