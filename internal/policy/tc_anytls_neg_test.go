package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// PR-G4 C5 pre-delete backfill, negatives (blueprint part 2 C4-f):
// tests/test_anytls_support.py rows 5, 6, 9 (tsv rows 89, 90, 93).

// Row 5: test_negative_cases_and_existing_outputs_preserved_on_failure.
func TestTC_AnyTLS_NegativeCasesPreserveOutputsNoLeak(t *testing.T) {
	const sentinel = "UltraSecretSentinel_DoNotLeak!99"
	base := `    server: "at.example.invalid"` + "\n" + `    port: "8443"` + "\n" + `    password: "` + sentinel + `"` + "\n" + `    sni: "www.apple.com"` + "\n"
	at := "    type: anytls\n"
	vl := `    server: "vl.example.invalid"` + "\n" + `    port: "443"` + "\n" + `    uuid: "` + atUUID + `"` + "\n" +
		`    sni: "www.microsoft.com"` + "\n" + `    public_key: "` + atPubkey + `"` + "\n" + `    short_id: "01020304"` + "\n"
	cases := []struct{ name, block string }{
		{"missing_server", at + `    port: "8443"` + "\n" + `    password: "` + sentinel + `"` + "\n" + `    sni: "www.apple.com"` + "\n"},
		{"missing_port", at + `    server: "at.example.invalid"` + "\n" + `    password: "` + sentinel + `"` + "\n" + `    sni: "www.apple.com"` + "\n"},
		{"missing_password", at + `    server: "at.example.invalid"` + "\n" + `    port: "8443"` + "\n" + `    sni: "www.apple.com"` + "\n"},
		{"placeholder_password", at + `    server: "at.example.invalid"` + "\n" + `    port: "8443"` + "\n" + `    password: "<INPUT_ANYTLS_PASS>"` + "\n" + `    sni: "www.apple.com"` + "\n"},
		{"whitespace_password", at + `    server: "at.example.invalid"` + "\n" + `    port: "8443"` + "\n" + `    password: "   "` + "\n" + `    sni: "www.apple.com"` + "\n"},
		{"missing_sni", at + `    server: "at.example.invalid"` + "\n" + `    port: "8443"` + "\n" + `    password: "` + sentinel + `"` + "\n"},
		{"invalid_sni_url", at + strings.Replace(base, `"www.apple.com"`, `"https://www.apple.com"`, 1)},
		{"explicit_empty_type_blank", "    type:\n" + base},
		{"explicit_empty_type_quotes", "    type: \"\"\n" + base},
		{"explicit_null_type", "    type: null\n" + base},
		{"unknown_type", "    type: trojan\n" + base},
		{"uppercase_type", "    type: AnyTLS\n" + base},
		{"duplicate_key", at + strings.Replace(base, `    sni:`, `    password: "dup"`+"\n"+`    sni:`, 1)},
		{"fingerprint_alias_rejected", at + base + "    fingerprint: \"chrome\"\n"},
		{"cross_proto_anytls_with_uuid_before_type", `    uuid: "` + atUUID + `"` + "\n" + base + at},
		{"cross_proto_anytls_with_pubkey", at + base + `    public_key: "` + atPubkey + `"` + "\n"},
		{"cross_proto_vless_omitted_with_password", vl + `    password: "` + sentinel + `"` + "\n"},
		{"cross_proto_vless_explicit_with_skip_cert", "    type: vless\n" + vl + "    skip_cert_verify: true\n"},
		{"port_zero", at + strings.Replace(base, `"8443"`, `"0"`, 1)},
		{"port_too_high", at + strings.Replace(base, `"8443"`, `"65536"`, 1)},
		{"port_leading_zero", at + strings.Replace(base, `"8443"`, `"0443"`, 1)},
		{"skip_cert_quoted_true", at + base + "    skip_cert_verify: \"true\"\n"},
		{"skip_cert_yes", at + base + "    skip_cert_verify: yes\n"},
		{"skip_cert_one", at + base + "    skip_cert_verify: 1\n"},
		{"idle_check_zero", at + base + "    idle_session_check_interval: 0\n"},
		{"idle_timeout_negative", at + base + "    idle_session_timeout: -5\n"},
		{"min_idle_negative", at + base + "    min_idle_session: -1\n"},
		{"min_idle_float", at + base + "    min_idle_session: 1.5\n"},
		{"unclosed_password_quote", at + strings.Replace(base, sentinel+`"`, sentinel, 1)},
	}
	tmp := t.TempDir()
	tpl := tbMainTemplate(t)
	land, cfg, exp := filepath.Join(tmp, "landing_nodes.yaml"), filepath.Join(tmp, "rendered.yaml"), filepath.Join(tmp, "exported.yaml")
	orig := map[string]string{land: "# ORIGINAL LANDING CONTENT\n", cfg: "# ORIGINAL CONFIG CONTENT\n", exp: "# ORIGINAL EXPORT CONTENT\n"}
	for p, b := range orig {
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range cases {
		sec := atWriteSecrets(t, tmp, "secrets.yaml", atHeader()+"vps_nodes:\n  - name: \"BAD\"\n    region: \"US\"\n"+c.block)
		r1 := cmdRender(sec, tpl, land, cfg, false)
		r2 := cmdExportFull(sec, tpl, exp, "", false)
		if r1.Code == 0 || r2.Code == 0 {
			t.Fatalf("%s: render rc=%d export rc=%d, both must fail", c.name, r1.Code, r2.Code)
		}
		if strings.Contains(r1.OutText+r1.ErrText+r2.OutText+r2.ErrText, sentinel) {
			t.Fatalf("%s: secret leaked", c.name)
		}
		for p, b := range orig {
			if got, _ := os.ReadFile(p); string(got) != b {
				t.Fatalf("%s: output %s changed on failure", c.name, filepath.Base(p))
			}
		}
	}
}

var atVLESSPayload = `{"server": "203.0.113.88", "port": 443, "uuid": "` + atUUID + `", "public_key": "` + strings.Repeat("B", 43) + `", "short_id": "aabbccdd", "sni": "www.cloudflare.com"}`

// Row 6: test_pull_vps_rejects_anytls_without_modifying_secrets_and_allows_vless.
func TestTC_AnyTLS_PullVPSRejectsAnyTLSKeepsSecretsAllowsVLESS(t *testing.T) {
	pw := "PullVpsSentinelPass!123"
	body := atHeader() + "vps_nodes:\n" +
		"  - name: \"LAX\"\n    region: \"US\"\n    server: \"198.51.100.1\"\n    port: \"443\"\n    uuid: \"" + atUUID + "\"\n" +
		"    sni: \"www.microsoft.com\"\n    public_key: \"" + atPubkey + "\"\n    short_id: \"01020304\"\n" +
		"  - name: \"SG-AT\"\n    region: \"AP\"\n    type: anytls\n    server: \"198.51.100.9\"\n    port: \"8443\"\n" +
		"    password: \"" + pw + "\"\n    sni: \"www.apple.com\"\n"
	tmp := t.TempDir()
	sec := atWriteSecrets(t, tmp, "secrets.yaml", body)
	for _, dry := range []bool{false, true} {
		r := cmdUpdateVPSNode(strings.NewReader(atVLESSPayload), sec, "SG-AT", dry)
		if r.Code != 1 || !strings.Contains(r.ErrText, "不支持该协议回填") || strings.Contains(r.OutText+r.ErrText, pw) {
			t.Fatalf("dry=%v anytls target: (%d, %q)", dry, r.Code, r.ErrText)
		}
		if _, err := os.Stat(sec + ".bak"); err == nil {
			t.Fatal(".bak must not be created")
		}
		if got, _ := os.ReadFile(sec); string(got) != body {
			t.Fatalf("dry=%v: secrets.yaml modified", dry)
		}
	}
	r := cmdUpdateVPSNode(strings.NewReader(atVLESSPayload), sec, "LAX", false)
	if r.Code != 0 || strings.Contains(r.OutText+r.ErrText, pw) {
		t.Fatalf("vless target: (%d, %q)", r.Code, r.ErrText)
	}
	nodes := atParsedNodes(t, sec)
	if nodes["LAX"]["server"] != "203.0.113.88" || nodes["SG-AT"]["type"] != "anytls" || nodes["SG-AT"]["password"] != pw {
		t.Fatalf("after vless update: %v", nodes)
	}
}

func atParsedNodes(t *testing.T, sec string) map[string]Node {
	t.Helper()
	data, err := ParseSecretsYAML(sec)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Node{}
	for _, n := range data.VPSNodes {
		name, _ := n["name"].(string)
		out[name] = n
	}
	return out
}

// Row 9: test_pull_vps_escaped_yaml_node_name_unified_targeting.
func TestTC_AnyTLS_PullVPSEscapedNodeNameTargeting(t *testing.T) {
	pw := "EscapedNodeAnyTls!Pass99"
	payload := `{"server": "203.0.113.77", "port": 443, "uuid": "` + atUUID + `", "public_key": "` + strings.Repeat("C", 43) + `", "short_id": "deadbeef", "sni": "www.cloudflare.com"}`
	vless := func(server, sid string) string {
		return "    server: \"" + server + "\"\n    port: \"443\"\n    uuid: \"" + atUUID + "\"\n    sni: \"www.microsoft.com\"\n" +
			"    public_key: \"" + atPubkey + "\"\n    short_id: \"" + sid + "\"\n"
	}
	anytls := func(server string) string {
		return "    type: anytls\n    server: \"" + server + "\"\n    port: \"8443\"\n    password: \"" + pw + "\"\n    sni: \"www.apple.com\"\n"
	}
	caseA := atHeader() + "vps_nodes:\n" +
		"  - name: \"O''Brien\"\n    region: \"AP\"\n" + anytls("decoy.example.invalid") +
		"  - name: 'O''Brien'\n    region: \"US\"\n" + vless("198.51.100.10", "01020304") +
		"  - name: \"LAX\"\n    region: \"US\"\n" + vless("198.51.100.11", "05060708")
	caseB := atHeader() + "vps_nodes:\n" +
		"  - name: \"O''Brien\"\n    region: \"US\"\n" + vless("198.51.100.10", "01020304") +
		"  - name: 'O''Brien'\n    region: \"AP\"\n" + anytls("198.51.100.20")
	tmp := t.TempDir()
	secA := atWriteSecrets(t, tmp, "secrets_a.yaml", caseA)
	r := cmdUpdateVPSNode(strings.NewReader(payload), secA, "O'Brien", false)
	if r.Code != 0 || strings.Contains(r.OutText+r.ErrText, pw) {
		t.Fatalf("case a: (%d, %q)", r.Code, r.ErrText)
	}
	n := atParsedNodes(t, secA)
	if n["O'Brien"]["server"] != "203.0.113.77" || n["O'Brien"]["short_id"] != "deadbeef" ||
		n["O''Brien"]["server"] != "decoy.example.invalid" || n["O''Brien"]["password"] != pw || n["LAX"]["server"] != "198.51.100.11" {
		t.Fatalf("case a nodes: %v", n)
	}
	secB := atWriteSecrets(t, tmp, "secrets_b.yaml", caseB)
	for _, dry := range []bool{false, true} {
		r := cmdUpdateVPSNode(strings.NewReader(payload), secB, "O'Brien", dry)
		if r.Code != 1 || !strings.Contains(r.ErrText, "不支持该协议回填") || strings.Contains(r.OutText+r.ErrText, pw) {
			t.Fatalf("case b dry=%v: (%d, %q)", dry, r.Code, r.ErrText)
		}
		if _, err := os.Stat(secB + ".bak"); err == nil {
			t.Fatal("case b: .bak must not be created")
		}
		if got, _ := os.ReadFile(secB); string(got) != caseB {
			t.Fatalf("case b dry=%v: secrets modified", dry)
		}
	}
}
