//go:build linux

package surface

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

func (b *cfgBox) subGuard() map[string]string {
	b.t.Helper()
	for _, entry := range b.ok("secret_list", map[string]any{})["secrets"].([]any) {
		item := entry.(map[string]any)
		if item["ref"] == "sub_a" {
			return map[string]string{"base": "1", "replace": "s1", "match": item["fingerprint"].(string)}
		}
	}
	b.t.Fatal("missing subscription")
	return nil
}

func TestSecretBatchAllOrNothing(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	read := func(name string) []byte {
		raw, e := os.ReadFile(filepath.Join(b.etc, name))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	orig, doc := read("secrets.yaml"), read("intent.json")
	row := map[string]any{"ref": "sub_a", "type": "url", "value": "https://new.example.invalid/CANARY"}
	row["fields"] = b.subGuard()
	valid := map[string]any{"ref": "extra", "type": "url", "value": cfgCanaryURL}
	check := func(p any, code string) {
		t.Helper()
		b.fail("secret_batch", js(t, p), code)
		if !bytes.Equal(orig, read("secrets.yaml")) || !bytes.Equal(doc, read("intent.json")) {
			t.Fatal("partial batch after failure")
		}
	}
	for _, last := range []any{nil, 3, row, map[string]any{"ref": "x", "type": "url", "value": 12}, map[string]any{"ref": "x", "type": "url", "value": cfgCanaryURL, "ubus_rpc_session": "forbidden"}} {
		check(map[string]any{"items": []any{row, valid, last}}, codeInvalidParam)
	}
	check(map[string]any{"items": []any{}}, codeInvalidParam)
	check(map[string]any{"items": make([]any, 65)}, codeInvalidParam)
	check(map[string]any{"items": []any{row, valid, map[string]any{"ref": "pat", "type": "token", "value": "badCANARY"}}}, codeValidation)
	check(map[string]any{"items": []any{row, map[string]any{"ref": "pat", "type": "url", "value": cfgCanaryURL}}}, codeInUse)
	check(map[string]any{"items": []any{row}, "initial": minimalIntent()}, codeConflict)
	check(map[string]any{"items": []any{row}, "rotate": map[string]any{"ref": "sub_a", "protocol": "trojan"}}, codeInvalidParam)
	check(map[string]any{"items": []any{row}, "rotate": map[string]any{"ref": "in_test", "protocol": "http"}}, codeValidation)
	check(map[string]any{"items": []any{row}, "rotate": map[string]any{"ref": "in_test", "protocol": "trojan", "extra": 1}}, codeInvalidParam)
	lock, err := platform.TryLockFile(filepath.Join(b.etc, ".cfg.lock"))
	if err != nil {
		t.Fatal(err)
	}
	check(map[string]any{"items": []any{row, valid}}, codeBusy)
	lock.Close()
	b.ok("secret_batch", map[string]any{"items": []any{row, valid}})
	st, err := vault.Load(b.etc)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := st.Cred("sub_a")
	v, _ := st.Cred("extra")
	if a.Value != row["value"] || v.Value != cfgCanaryURL || !bytes.Equal(doc, read("intent.json")) {
		t.Fatal("incorrect batch result")
	}
}

func TestSecretBatchInitialAndRotate(t *testing.T) {
	b := newCfgBox(t)
	row := map[string]any{"ref": "sub_a", "type": "url", "value": cfgCanaryURL}
	req := map[string]any{"items": []any{row}, "initial": minimalIntent()}
	b.fail("secret_batch", js(t, req), codeValidation)
	for _, f := range []string{"intent.json", "secrets.yaml"} {
		if _, err := os.Stat(filepath.Join(b.etc, f)); !os.IsNotExist(err) {
			t.Fatal("failed setup left data")
		}
	}
	req["initial"] = map[string]any{"schema_version": 1, "airports": minimalIntent()["airports"]}
	if b.ok("secret_batch", req)["revision"] != float64(1) {
		t.Fatal("initial revision")
	}
	b.fail("secret_batch", js(t, req), codeConflict)
	delete(req, "initial")
	req["rotate"] = map[string]any{"ref": "in_test", "protocol": "trojan"}
	row["fields"] = b.subGuard()
	row["value"] = "https://next.example.invalid/CANARY"
	path := clientPath(b.etc, "in_test")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(vault.Path(b.etc))
	b.fail("secret_batch", js(t, req), codeInternal)
	after, _ := os.ReadFile(vault.Path(b.etc))
	if !bytes.Equal(before, after) {
		t.Fatal("client write failure changed vault")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	resp := b.ok("secret_batch", req)
	for _, k := range []string{"one_time_client", "export_path", "secret", "items"} {
		if _, ok := resp[k]; ok {
			t.Fatal("private response field")
		}
	}
	if fi, e := os.Stat(path); e != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("missing private client")
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b.fail("secret_batch", js(t, req), codeConflict)
	row["fields"] = b.subGuard()
	b.ok("secret_batch", req)
	if next, err := os.ReadFile(path); err != nil || bytes.Equal(first, next) {
		t.Fatal("explicit rotation was skipped")
	}
	st, err := vault.Load(b.etc)
	if err != nil {
		t.Fatal(err)
	}
	if typ, _ := st.TypeOf("in_test"); typ != vault.TypeInboundCred {
		t.Fatal("missing inbound secret")
	}
}

func TestIdenticalSavesKeepFilesAndRepairPermissions(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
	stat := func(name string) os.FileInfo {
		t.Helper()
		fi, e := os.Lstat(filepath.Join(b.etc, name))
		if e != nil {
			t.Fatal(e)
		}
		return fi
	}
	files := []string{"intent.json", "secrets.yaml", ".cfg.lock"}
	before := map[string]os.FileInfo{}
	for _, name := range files {
		before[name] = stat(name)
	}
	row := map[string]any{"ref": "sub_a", "type": "url", "value": cfgCanaryURL}
	save := func() {
		b.ok("secret_set", row)
		b.ok("secret_batch", map[string]any{"items": []any{row, map[string]any{"ref": "pat", "type": "token", "value": cfgCanaryToken}}})
		b.ok("intent_set", map[string]any{"base_revision": 1, "intent": minimalIntent()})
	}
	save()
	for _, name := range files {
		if !platform.SameRevision(before[name], stat(name)) {
			t.Fatalf("rewrote %s", name)
		}
		if err := os.Chmod(filepath.Join(b.etc, name), 0644); err != nil {
			t.Fatal(err)
		}
	}
	save()
	for _, name := range files {
		if stat(name).Mode() != 0600 {
			t.Fatalf("unsafe mode on %s", name)
		}
	}
}
func TestIdenticalCredentialPreservesTimestamp(t *testing.T) {
	st := vault.New()
	for _, step := range [][3]string{{"a", "first", "first"}, {"a", "second", "first"}, {"b", "third", "third"}} {
		c := vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"server": step[0]}}
		if err := st.PutIfChanged("node_a", c, step[1]); err != nil {
			t.Fatal(err)
		}
		if v, ok := st.Cred("node_a"); !ok || v.UpdatedAt != step[2] || v.Fields["server"] != step[0] {
			t.Fatal("wrong value or timestamp")
		}
	}
}
