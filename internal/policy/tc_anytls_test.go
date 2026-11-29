package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// PR-G4 C5 pre-delete backfill (blueprint part 2 C4-f): Go successors of
// tests/test_anytls_support.py 28-item rows 1-6 and 9 (tsv rows 85-90, 93).
// Each test calls the production command functions directly and keeps the
// Python assertions (outputs, file modes, log leakage, unchanged files).

var (
	atUUID   = strings.Join([]string{"11111111", "2222", "4333", "8444", "555555555555"}, "-")
	atPubkey = strings.Repeat("A", 43)
)

func atHeader() string {
	return "controller_secret: \"SynthCtrlSecret1234567890\"\n" +
		"controller_bind: \"127.0.0.1:9090\"\n" +
		"proxy_bind: \"127.0.0.1\"\n" +
		"subscriptions:\n" +
		"  primary: \"https://primary.example.invalid/sub\"\n"
}

func atWriteSecrets(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func atProxies(t *testing.T, path string) (map[string]map[string]any, []string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	byName := map[string]map[string]any{}
	var order []string
	list, _ := doc["proxies"].([]any)
	for _, it := range list {
		m, _ := it.(map[string]any)
		name, _ := m["name"].(string)
		byName[name] = m
		order = append(order, name)
	}
	return byName, order
}

func atMustOK(t *testing.T, what string, r Result) string {
	t.Helper()
	if r.Code != 0 {
		t.Fatalf("%s rc=%d: %s", what, r.Code, r.ErrText)
	}
	return r.OutText + r.ErrText
}

// Row 1: test_vless_omitted_vs_explicit_type_byte_for_byte_identical.
func TestTC_AnyTLS_VLESSOmittedVsExplicitTypeIdentical(t *testing.T) {
	node := "    server: \"vless.example.invalid\"\n    port: \"443\"\n    uuid: \"" + atUUID + "\"\n" +
		"    sni: \"www.microsoft.com\"\n    public_key: \"" + atPubkey + "\"\n    short_id: \"01020304\"\n" +
		"    relay_group: \"🚀 机场跳板\"\n"
	head := "vps_nodes:\n  - name: \"LAX\"\n    region: \"US\"\n"
	bodies := map[string]string{
		"legacy": atHeader() + head + node,
		"first":  atHeader() + "vps_nodes:\n  - type: \"vless\"\n    name: \"LAX\"\n    region: \"US\"\n" + node,
		"last":   atHeader() + head + node + "    type: vless\n",
	}
	tmp := t.TempDir()
	tpl := tbMainTemplate(t)
	out := map[string][3]string{}
	for label, body := range bodies {
		sec := atWriteSecrets(t, tmp, "sec_"+label+".yaml", body)
		land := filepath.Join(tmp, label+"_landing.yaml")
		cfg := filepath.Join(tmp, label+"_rendered.yaml")
		exp := filepath.Join(tmp, label+"_exported.yaml")
		atMustOK(t, label+" render", cmdRender(sec, tpl, land, cfg, false))
		atMustOK(t, label+" export", cmdExportFull(sec, tpl, exp, "", false))
		var v [3]string
		for i, p := range []string{land, cfg, exp} {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			v[i] = string(b)
		}
		out[label] = v
	}
	if out["legacy"] != out["first"] || out["legacy"] != out["last"] {
		t.Fatal("explicit `type: vless` must render byte-for-byte identical to the omitted type")
	}
}

// Row 2: test_mixed_vless_and_anytls_render_export_and_optional_defaults.
func TestTC_AnyTLS_MixedRenderExportAndOptionalDefaults(t *testing.T) {
	pw := "SynthAnyTlsPass_Basic_01"
	body := atHeader() + "vps_nodes:\n" +
		"  - name: \"LAX\"\n    region: \"US\"\n    server: \"vless.example.invalid\"\n    port: \"443\"\n" +
		"    uuid: \"" + atUUID + "\"\n    sni: \"www.microsoft.com\"\n    public_key: \"" + atPubkey + "\"\n    short_id: \"01020304\"\n" +
		"  - name: \"SG-AT\"\n    region: \"AP\"\n    server: \"anytls.example.invalid\"\n    port: \"8443\"\n" +
		"    password: \"" + pw + "\"\n    sni: \"www.apple.com\"\n    relay_group: \"🎮 游戏专用\"\n    type: anytls\n"
	tmp := t.TempDir()
	tpl := tbMainTemplate(t)
	sec := atWriteSecrets(t, tmp, "secrets.yaml", body)
	land, cfg, exp := filepath.Join(tmp, "landing_nodes.yaml"), filepath.Join(tmp, "rendered.yaml"), filepath.Join(tmp, "exported.yaml")
	logs := atMustOK(t, "render", cmdRender(sec, tpl, land, cfg, false)) +
		atMustOK(t, "export", cmdExportFull(sec, tpl, exp, "", false)) +
		atMustOK(t, "render dry", cmdRender(sec, tpl, land, cfg, true)) +
		atMustOK(t, "export dry", cmdExportFull(sec, tpl, exp, "", true))
	if runtime.GOOS != "windows" {
		for _, p := range []string{land, cfg, exp} {
			if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode %v, want 0600", p, st.Mode().Perm())
			}
		}
	}
	if strings.Contains(logs, pw) {
		t.Fatal("anytls password leaked into render/export output")
	}
	byName, order := atProxies(t, land)
	if len(order) != 4 {
		t.Fatalf("landing proxies = %v", order)
	}
	if byName["US-Self-Direct-LAX"]["type"] != "vless" || byName["US-Self-Direct-LAX"]["dialer-proxy"] != nil {
		t.Fatalf("vless direct = %v", byName["US-Self-Direct-LAX"])
	}
	if byName["US-Self-Relay-LAX"]["dialer-proxy"] != "🚀 机场跳板" {
		t.Fatalf("vless relay = %v", byName["US-Self-Relay-LAX"])
	}
	d, r := byName["AP-Self-Direct-SG-AT"], byName["AP-Self-Relay-SG-AT"]
	want := map[string]any{"type": "anytls", "server": "anytls.example.invalid", "port": 8443, "password": pw, "sni": "www.apple.com"}
	for k, v := range want {
		if d[k] != v {
			t.Fatalf("anytls direct %s = %#v, want %#v", k, d[k], v)
		}
	}
	for _, k := range []string{"dialer-proxy", "client-fingerprint", "skip-cert-verify", "idle-session-check-interval", "idle-session-timeout", "min-idle-session"} {
		if _, ok := d[k]; ok {
			t.Fatalf("anytls direct must not carry %s", k)
		}
	}
	if r["dialer-proxy"] != "🎮 游戏专用" {
		t.Fatalf("anytls relay dialer-proxy = %v", r["dialer-proxy"])
	}
	rp, dp := map[string]any{}, map[string]any{}
	for k, v := range r {
		if k != "name" && k != "dialer-proxy" {
			rp[k] = v
		}
	}
	for k, v := range d {
		if k != "name" {
			dp[k] = v
		}
	}
	if !atSame(rp, dp) {
		t.Fatalf("relay params %v != direct params %v", rp, dp)
	}
	wantList := "direct\tUS-Self-Direct-LAX\nrelay\tUS-Self-Relay-LAX\ndirect\tAP-Self-Direct-SG-AT\nrelay\tAP-Self-Relay-SG-AT\n"
	if got := cmdListNodes(land); got.Code != 0 || got.OutText != wantList {
		t.Fatalf("list-nodes = (%d, %q)", got.Code, got.OutText)
	}
	expByName, _ := atProxies(t, exp)
	if len(expByName) != len(byName) || !atSame(expByName["AP-Self-Direct-SG-AT"], d) || !atSame(expByName["AP-Self-Relay-SG-AT"], r) {
		t.Fatal("export-full must embed the same anytls nodes")
	}
	atAssertNoFileProviders(t, exp)
}

// atSame compares two decoded YAML maps by their sorted key=value form.
func atSame(a, b map[string]any) bool { return atCanon(a) == atCanon(b) }

func atCanon(m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&sb, "%s=%#v;", k, m[k])
	}
	return sb.String()
}

func atAssertNoFileProviders(t *testing.T, path string) {
	t.Helper()
	raw, _ := os.ReadFile(path)
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"proxy-providers", "rule-providers"} {
		provs, _ := doc[key].(map[string]any)
		for name, p := range provs {
			if m, _ := p.(map[string]any); m["type"] == "file" {
				t.Fatalf("%s %s is a file provider", key, name)
			}
		}
	}
}

// Row 3: test_optional_fields_and_explicit_zero_min_idle_session.
func TestTC_AnyTLS_OptionalFieldsAndZeroMinIdle(t *testing.T) {
	pw := "SynthOptPass!@#123"
	body := atHeader() + "vps_nodes:\n" +
		"  - name: \"AT1\"\n    type: anytls\n    server: \"at1.example.invalid\"\n    port: \"443\"\n    password: \"" + pw + "\"\n" +
		"    sni: \"www.icloud.com\"\n    client_fingerprint: \"chrome\"\n    skip_cert_verify: false\n" +
		"    idle_session_check_interval: 30\n    idle_session_timeout: 60\n    min_idle_session: 0\n" +
		"  - name: \"AT2\"\n    region: \"US\"\n    type: anytls\n    server: \"at2.example.invalid\"\n    port: 8443\n" +
		"    password: \"" + pw + "\"\n    sni: \"www.apple.com\"\n    skip_cert_verify: true\n    min_idle_session: \"3\"\n"
	tmp := t.TempDir()
	tpl := tbMainTemplate(t)
	sec := atWriteSecrets(t, tmp, "secrets.yaml", body)
	land, cfg, exp := filepath.Join(tmp, "landing.yaml"), filepath.Join(tmp, "cfg.yaml"), filepath.Join(tmp, "exp.yaml")
	atMustOK(t, "render", cmdRender(sec, tpl, land, cfg, false))
	atMustOK(t, "export", cmdExportFull(sec, tpl, exp, "", false))
	for _, p := range []string{land, exp} {
		byName, _ := atProxies(t, p)
		p1 := byName["Self-Direct-Reality"]
		if p1["client-fingerprint"] != "chrome" || p1["skip-cert-verify"] != false ||
			p1["idle-session-check-interval"] != 30 || p1["idle-session-timeout"] != 60 {
			t.Fatalf("%s: AT1 = %v", p, p1)
		}
		if v, ok := p1["min-idle-session"]; !ok || v != 0 {
			t.Fatalf("%s: AT1 min-idle-session = %#v (must be int 0)", p, v)
		}
		p2 := byName["US-Self-Relay-AT2"]
		if p2["skip-cert-verify"] != true || p2["min-idle-session"] != 3 {
			t.Fatalf("%s: AT2 = %v", p, p2)
		}
		if _, ok := p2["client-fingerprint"]; ok {
			t.Fatalf("%s: AT2 must not carry client-fingerprint", p)
		}
	}
}

// Row 4: test_special_char_password_round_trip_and_redaction.
func TestTC_AnyTLS_SpecialCharPasswordRoundTripNoLeak(t *testing.T) {
	cases := []struct{ label, want, literal string }{
		{"dq_specials", `  p@ss\"w\\o'rd:#!$%&@中文  `, `"  p@ss\\\"w\\\\o'rd:#!$%&@中文  "`},
		{"sq_specials", `  p'ss\w"o:r#d  `, `'  p''ss\w"o:r#d  '`},
		{"bool_lookalike", "true", `"true"`},
		{"null_lookalike", "null", `"null"`},
		{"numeric_leading_zero", "001234", `"001234"`},
	}
	tpl := tbMainTemplate(t)
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			body := atHeader() + "vps_nodes:\n  - name: \"PW\"\n    region: \"US\"\n    type: anytls\n" +
				"    server: \"pw.example.invalid\"\n    port: \"8443\"\n    password: " + c.literal + "\n    sni: \"www.apple.com\"\n"
			tmp := t.TempDir()
			sec := atWriteSecrets(t, tmp, "secrets.yaml", body)
			land, cfg, exp := filepath.Join(tmp, "landing.yaml"), filepath.Join(tmp, "cfg.yaml"), filepath.Join(tmp, "exp.yaml")
			logs := atMustOK(t, "render", cmdRender(sec, tpl, land, cfg, false)) +
				atMustOK(t, "export", cmdExportFull(sec, tpl, exp, "", false)) +
				atMustOK(t, "render dry", cmdRender(sec, tpl, land, cfg, true)) +
				atMustOK(t, "export dry", cmdExportFull(sec, tpl, exp, "", true))
			if c.label != "bool_lookalike" && c.label != "null_lookalike" && strings.Contains(logs, c.want) {
				t.Fatal("special password leaked into logs")
			}
			for _, p := range []string{land, exp} {
				byName, _ := atProxies(t, p)
				for name, px := range byName {
					if s, ok := px["password"].(string); !ok || s != c.want {
						t.Fatalf("%s %s password = %#v", p, name, px["password"])
					}
				}
			}
		})
	}
}
