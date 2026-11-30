//go:build linux

package surface

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// T-C V2-3: inbound_rotate / inbound_export through the real `__rpcd call`
// path and the `homenet inbound` CLI. The canaries are a synthetic PEM key
// body for cert_ref and every generated Reality private key: neither may
// appear in any RPC/CLI output, stderr or client.json.

const inCanaryKeyBody = "Q0FOQVJZaW5ib3VuZENlcnRQcml2YXRlS2V5MDAwMQ=="

func inCanaryPEM() string {
	return "-----BEGIN " + "PRIVATE KEY-----\n" + inCanaryKeyBody + "\n-----END " + "PRIVATE KEY-----\n"
}

const inCert = "-----BEGIN CERTIFICATE-----\nU1lOVEhFVElDQ0VSVA==\n-----END CERTIFICATE-----\n"

// inboundBox seeds a valid v4 intent with a vless-reality and a trojan
// listener, the cert pair and endpoint.
func inboundBox(t *testing.T) *cfgBox {
	b := newCfgBox(t)
	b.seed()
	b.ok("secret_set", map[string]any{"ref": "cert", "type": "pem_pair", "fields": map[string]any{"cert": inCert, "key": inCanaryPEM()}})
	b.ok("secret_set", map[string]any{"ref": "ep", "type": "endpoint", "fields": map[string]any{"host": "home.example.com", "external_port": "40443"}})
	return b
}

func (b *cfgBox) rotate(ref, proto string) map[string]any {
	b.t.Helper()
	m, raw, rc := b.call("inbound_rotate", js(b.t, map[string]any{"ref": ref, "protocol": proto}))
	if rc != 0 || m["ok"] != true {
		b.t.Fatalf("rotate %s: %v", proto, m["code"])
	}
	b.noInCanary("inbound_rotate", raw)
	return m
}

// noInCanary: no cert key body, no PEM private key marker and no stored
// Reality private key (raw or re-encoded) in s.
func (b *cfgBox) noInCanary(where, s string) {
	b.t.Helper()
	bad := []string{inCanaryKeyBody, "PRIVATE KEY"}
	st, err := vault.Load(b.etc)
	if err == nil {
		for _, ref := range st.Refs() {
			if c, _ := st.Cred(ref); c.Fields["private_key"] != "" {
				raw, _ := base64.RawURLEncoding.DecodeString(c.Fields["private_key"])
				bad = append(bad, c.Fields["private_key"], base64.StdEncoding.EncodeToString(raw))
			}
		}
	}
	for _, c := range bad {
		if strings.Contains(s, c) {
			b.t.Fatalf("%s: server private key material in output (%d bytes)", where, len(s))
		}
	}
}

func inboundIntent() map[string]any {
	doc := minimalIntent()
	doc["inbound"] = map[string]any{"enabled": true, "lan_allow": []any{"192.168.1.0/24"}, "listeners": []any{
		map[string]any{"id": "rv", "mode": "public", "protocol": "vless-reality", "listen": "0.0.0.0", "port": 24443, "cred_ref": "in_rv",
			"endpoint_ref": "ep", "reality_server_names": []any{"www.example.com", "cdn.example.com"}},
		map[string]any{"id": "tj", "mode": "public", "protocol": "trojan", "listen": "::", "port": 24444, "cred_ref": "in_tj",
			"cert_ref": "cert", "route_mode": "home_direct"},
	}}
	return doc
}

func TestInboundRotateWritesPrivateClientFile(t *testing.T) {
	b := inboundBox(t)
	m := b.rotate("in_rv", "vless-reality")
	path := filepath.Join(b.etc, "export", "inbound-in_rv.client.json")
	oc, _ := m["one_time_client"].(map[string]any)
	if m["export_path"] != path || oc["public_key"] == nil || oc["private_key"] != nil || oc["uuid"] == nil {
		t.Fatalf("rotate body keys: %v", keysOf(oc))
	}
	for p, want := range map[string]os.FileMode{filepath.Dir(path): 0o700, path: 0o600} {
		if fi, err := os.Lstat(p); err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s mode %v", filepath.Base(p), err)
		}
	}
	raw, _ := os.ReadFile(path)
	b.noInCanary("client.json", string(raw))
	st, _ := vault.Load(b.etc)
	if c, _ := st.Cred("in_rv"); c.Type != vault.TypeInboundCred || c.Fields["private_key"] == "" {
		t.Fatal("vault inbound_cred not written")
	}
	// The rotated key differs and the old client file is replaced.
	m2 := b.rotate("in_rv", "vless-reality")
	if m2["one_time_client"].(map[string]any)["uuid"] == oc["uuid"] {
		t.Fatal("rotate must generate a new credential")
	}
	// secret_list / intent_get never return the generated values.
	l, raw2, _ := b.call("secret_list", "{}")
	b.noInCanary("secret_list", raw2)
	if strings.Contains(raw2, m2["one_time_client"].(map[string]any)["uuid"].(string)) || l["ok"] != true {
		t.Fatal("secret_list echoed a generated value")
	}
}

func keysOf(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestInboundRotateRejectsInvalidAndConflicts(t *testing.T) {
	t.Parallel() // rejection-only: own t.TempDir box, no task runner, no timing, no t.Setenv
	b := inboundBox(t)
	b.fail("inbound_rotate", `{"ref":"in_x","protocol":"http"}`, "E_VALIDATION")
	b.fail("inbound_rotate", `{"ref":"in_x","protocol":"ss2022","ss_cipher":"aes-256-gcm"}`, "E_VALIDATION")
	b.fail("inbound_rotate", `{"ref":"in_x","protocol":"trojan","ss_cipher":"2022-blake3-aes-128-gcm"}`, "E_VALIDATION")
	b.fail("inbound_rotate", `{"ref":"Bad-Ref","protocol":"trojan"}`, "E_VALIDATION")
	b.fail("inbound_rotate", `{"ref":"sub_a","protocol":"trojan"}`, "E_VALIDATION") // not an inbound_cred
	b.fail("inbound_rotate", `{"ref":"in_x"}`, "E_INVALID_PARAM")
	b.fail("inbound_rotate", `{"ref":"in_x","protocol":"trojan","extra":"CANARY"}`, "E_INVALID_PARAM")
	b.fail("inbound_rotate", `{"ref":"in_x","protocol":"trojan","ubus_rpc_session":1}`, "E_INVALID_PARAM")
	if _, err := os.Lstat(filepath.Join(b.etc, "export")); !os.IsNotExist(err) {
		t.Fatal("rejected rotate created the export directory")
	}
	m := b.rotate("in_ss", "ss2022")
	if m["one_time_client"].(map[string]any)["cipher"] != "2022-blake3-aes-128-gcm" {
		t.Fatal("ss_cipher default")
	}
}

func TestInboundRotateBusyWhenCfgLockHeld(t *testing.T) {
	b := inboundBox(t)
	f, err := platform.TryLockFileNoFollow(filepath.Join(b.etc, ".cfg.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b.fail("inbound_rotate", `{"ref":"in_tj","protocol":"trojan"}`, "E_BUSY")
	if _, err := os.Lstat(filepath.Join(b.etc, "export")); !os.IsNotExist(err) {
		t.Fatal("busy rotate wrote the client file")
	}
}

func TestInboundRotateSymlinkRefused(t *testing.T) {
	b := inboundBox(t)
	target := filepath.Join(b.root, "elsewhere")
	os.WriteFile(target, []byte("keep"), 0o600)
	os.MkdirAll(filepath.Join(b.etc, "export"), 0o700)
	if err := os.Symlink(target, filepath.Join(b.etc, "export", "inbound-in_tj.client.json")); err != nil {
		t.Fatal(err)
	}
	b.fail("inbound_rotate", `{"ref":"in_tj","protocol":"trojan"}`, "E_INTERNAL")
	if raw, _ := os.ReadFile(target); string(raw) != "keep" {
		t.Fatal("symlink target modified")
	}
	st, _ := vault.Load(b.etc)
	if _, ok := st.TypeOf("in_tj"); ok {
		t.Fatal("refused rotate must not store the credential")
	}
	os.Remove(filepath.Join(b.etc, "export", "inbound-in_tj.client.json"))
	os.Remove(filepath.Join(b.etc, "export"))
	if err := os.Symlink(b.root, filepath.Join(b.etc, "export")); err != nil {
		t.Fatal(err)
	}
	b.fail("inbound_rotate", `{"ref":"in_tj","protocol":"trojan"}`, "E_INTERNAL")
}

func TestInboundExportViewsAndCanaries(t *testing.T) {
	b := inboundBox(t)
	b.rotate("in_rv", "vless-reality")
	b.rotate("in_tj", "trojan")
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": inboundIntent()})
	before := dirDigest(t, b.etc)
	m, raw, rc := b.call("inbound_export", `{"listener_id":"rv"}`)
	if rc != 0 || m["ok"] != true {
		t.Fatalf("export: %v", m["code"])
	}
	b.noInCanary("inbound_export", raw)
	eb := m["export_bundle"].(map[string]any)
	for _, k := range []string{"uri", "clash_node_yaml", "clash_portable_yaml", "client_json", "notice"} {
		if eb[k] == nil {
			t.Fatalf("export_bundle missing %s", k)
		}
	}
	if !strings.Contains(eb["uri"].(string), "sni=www.example.com") || !strings.Contains(eb["uri"].(string), "home.example.com:40443") {
		t.Fatal("SNI must be reality_server_names[0], target the endpoint")
	}
	if !strings.Contains(eb["notice"].(string), "防火墙") || strings.Contains(eb["clash_portable_yaml"].(string), "rule-providers") {
		t.Fatal("notice / portable")
	}
	_, raw, _ = b.call("inbound_export", `{"listener_id":"tj","endpoint_override":{"host":"tj.example.com","port":2443}}`)
	b.noInCanary("inbound_export trojan", raw)
	if !strings.Contains(raw, "tj.example.com:2443") {
		t.Fatal("endpoint_override ignored")
	}
	b.fail("inbound_export", `{"listener_id":"absent"}`, "E_NOT_FOUND")
	b.fail("inbound_export", `{"listener_id":"tj","endpoint_override":{"host":"x","path":"y"}}`, "E_VALIDATION")
	b.fail("inbound_export", `{"listener_id":"tj","endpoint_override":{"port":0}}`, "E_VALIDATION")
	b.fail("inbound_export", `{}`, "E_INVALID_PARAM")
	if dirDigest(t, b.etc) != before {
		t.Fatal("inbound_export must write nothing")
	}
}

func TestInboundExportWithoutEndpointRefused(t *testing.T) {
	b := inboundBox(t)
	b.rotate("in_rv", "vless-reality")
	b.rotate("in_tj", "trojan")
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": inboundIntent()})
	b.fail("inbound_export", `{"listener_id":"tj"}`, "E_VALIDATION") // no endpoint_ref, no override
}

// dirDigest lists every path with its size and content under dir.
func dirDigest(t *testing.T, dir string) string {
	var w strings.Builder
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil {
			w.WriteString(p + "|" + fi.Mode().String() + "|")
			if fi.Mode().IsRegular() {
				b, _ := os.ReadFile(p)
				w.Write(b)
			}
		}
		return nil
	})
	return w.String()
}

func TestInboundCLIExportAndRotateReuseGuard(t *testing.T) {
	b := inboundBox(t)
	env := []string{"HOMENET_ETC=" + b.etc}
	out, errOut, rc := cliRun(t, env, "inbound", "rotate", "--ref", "in_rv", "--protocol", "vless-reality")
	if rc != 0 || !strings.Contains(out, "public_key") {
		t.Fatalf("cli rotate rc=%d", rc)
	}
	b.noInCanary("cli rotate", out+errOut)
	cliRun(t, env, "inbound", "rotate", "--ref", "in_tj", "--protocol", "trojan")
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": inboundIntent()})
	for _, f := range []string{"uri", "clash-node", "clash-portable", "json"} {
		out, errOut, rc := cliRun(t, env, "inbound", "export", "tj", "--host", "tj.example.com", "--port", "2443", "--format", f)
		if rc != 0 || !strings.Contains(out, "tj.example.com") {
			t.Fatalf("cli export %s rc=%d", f, rc)
		}
		b.noInCanary("cli export "+f, out+errOut)
		if f == "json" {
			var v map[string]any
			if json.Unmarshal([]byte(out), &v) != nil || v["password"] == nil {
				t.Fatal("json view")
			}
		}
	}
	for _, args := range [][]string{{"inbound"}, {"inbound", "export", "tj", "--format", "xml"}, {"inbound", "export", "tj"},
		{"inbound", "rotate", "--ref", "x"}, {"inbound", "export", "tj", "--format", "uri", "--port", "0"}} {
		if _, _, rc := cliRun(t, env, args...); rc == 0 {
			t.Errorf("%v accepted", args)
		}
	}
}
