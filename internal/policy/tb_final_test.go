package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// T-B ports for the last four files:
//   test_p1_runtime.py (4), test_pull_vps.py (3), test_router_fusion.py (2),
//   test_owrt_compat_fixes.py (1).

func tbUuid(parts ...string) string { return strings.Join(parts, "-") }

func tbPullSecrets(t *testing.T, path string) {
	t.Helper()
	oldUUID := tbUuid("11111111", "1111", "4111", "8111", "111111111111")
	txt := "# Top comment preserved\n" +
		"controller_secret: \"StrongCtrlSecret1234567890\"\n" +
		"controller_bind: \"127.0.0.1:9090\"\n" +
		"proxy_bind: \"127.0.0.1\"\n\n" +
		"# Subscriptions comment preserved\n" +
		"subscriptions:\n" +
		"  primary: \"https://primary.example.invalid/sub\"\n" +
		"  backups:\n" +
		"    - name: \"prpr\"\n" +
		"      url: \"https://prpr.example.invalid/sub\"\n\n" +
		"# VPS nodes comment preserved\n" +
		"vps_nodes:\n" +
		"  - name: \"LAX\"\n" +
		"    region: \"US\"\n" +
		"    server: \"198.51.100.1\"\n" +
		"    port: \"443\"\n" +
		"    uuid: \"" + oldUUID + "\"\n" +
		"    sni: \"www.microsoft.com\"\n" +
		"    public_key: \"" + strings.Repeat("A", 43) + "\"\n" +
		"    short_id: \"01020304\"\n" +
		"    relay_group: \"🚀 机场跳板\"\n" +
		"  - name: \"TYO\"\n" +
		"    region: \"AP\"\n" +
		"    server: \"198.51.100.2\"\n" +
		"    port: \"8443\"\n" +
		"    uuid: \"" + oldUUID + "\"\n" +
		"    sni: \"www.apple.com\"\n" +
		"    public_key: \"" + strings.Repeat("A", 43) + "\"\n" +
		"    short_id: \"05060708\"\n" +
		"    relay_group: \"🚀 机场跳板\"\n\n" +
		"personal_domains:\n" +
		"  - \"ddns.example.invalid\"\n"
	tbWrite(t, path, txt, 0o600)
}

// 1) p1_runtime::test_reject_duplicate_key_tab_odd_indent_unknown_field
func TestTB_P1_RejectStrictYAMLBadCases(t *testing.T) {
	bad := map[string]string{
		"duplicate":  "controller_secret: \"a\"\ncontroller_secret: \"b\"\n",
		"tab":        "gist:\n\ttoken: \"x\"\n",
		"odd-indent": "gist:\n   token: \"x\"\n",
		"unknown":    "unknown_top_key: \"x\"\n",
		"bad-field":  "vps_nodes:\n  - name: \"N1\"\n    bad_field: \"x\"\n",
	}
	for name, body := range bad {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "secrets.yaml")
			tbWrite(t, p, body, 0o600)
			if _, err := ParseSecretsYAML(p); err == nil {
				t.Fatalf("%s must be rejected", name)
			}
		})
	}
}

// 2) p1_runtime::test_reject_invalid_node_fields_and_duplicate_names
func TestTB_P1_RejectInvalidNodeFields(t *testing.T) {
	uuid := tbUuid("11111111", "2222", "4333", "8444", "555555555555")
	body := "\ncontroller_secret: \"StrongDummySecret123456\"\n" +
		"controller_bind: \"127.0.0.1:9090\"\n" +
		"proxy_bind: \"127.0.0.1\"\n" +
		"subscriptions:\n  primary: \"https://example.invalid/sub\"\n" +
		"vps_nodes:\n" +
		"  - name: \"Dup\"\n    region: \"US\"\n    server: \"node1.example.invalid\"\n    port: \"70000\"\n" +
		"    uuid: \"not-a-uuid\"\n    sni: \"sni.example.invalid\"\n    public_key: \"short\"\n    short_id: \"xyz\"\n" +
		"  - name: \"Dup\"\n    region: \"US\"\n    server: \"node2.example.invalid\"\n    port: \"443\"\n" +
		"    uuid: \"" + uuid + "\"\n    sni: \"sni.example.invalid\"\n    public_key: \"" + strings.Repeat("A", 43) + "\"\n    short_id: \"01234567\"\n"
	dir := t.TempDir()
	sec := filepath.Join(dir, "secrets.yaml")
	tbWrite(t, sec, body, 0o600)
	res := cmdRender(sec, tbMainTemplate(t), filepath.Join(dir, "l.yaml"), filepath.Join(dir, "c.yaml"), true)
	if res.Code != 1 {
		t.Fatalf("render must reject invalid nodes, got %d (%q)", res.Code, res.ErrText)
	}
}

// 3) p1_runtime::test_multi_source_dedup_and_local_merge
func TestTB_P1_MultiSourceDedup(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "secrets.yaml")
	r1 := filepath.Join(dir, "r1.yaml")
	r2 := filepath.Join(dir, "r2.yaml")
	out := filepath.Join(dir, "high_risk_custom.yaml")
	tbWrite(t, sec, "high_risk_domains:\n  - \"DOMAIN-SUFFIX,local.invalid\"\n  - \"DOMAIN,dup.invalid\"\n", 0o600)
	tbWrite(t, r1, "payload:\n  - DOMAIN,dup.invalid\n  - DOMAIN-SUFFIX,remote1.invalid\n", 0o600)
	tbWrite(t, r2, "payload:\n  - IP-CIDR,198.51.100.0/24,no-resolve\n  - DOMAIN,dup.invalid\n", 0o600)
	if res := cmdMergeRules(sec, []string{r1, r2}, out, false); res.Code != 0 {
		t.Fatalf("merge-rules = (%d, %q)", res.Code, res.ErrText)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	txt := string(raw)
	if strings.Count(txt, "dup.invalid") != 1 {
		t.Fatalf("dup.invalid must appear once: %q", txt)
	}
	for _, want := range []string{"remote1.invalid", "local.invalid", "198.51.100.0/24"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("merged rules missing %q", want)
		}
	}
}

// 4) p1_runtime::test_reject_match_html_list_mrs_and_preserve_old
func TestTB_P1_RejectMatchHTMLListMRS(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "secrets.yaml")
	out := filepath.Join(dir, "high_risk_custom.yaml")
	tbWrite(t, sec, "high_risk_domains:\n", 0o600)
	tbWrite(t, out, "payload:\n  - DOMAIN,keep.old.invalid\n", 0o600)
	cases := map[string]string{
		"match": "payload:\n  - MATCH,DIRECT\n",
		"html":  "<!DOCTYPE html><html>404</html>",
		"list":  "DOMAIN,a.invalid\n",
		"mrs":   "binary",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, name)
			if name == "list" {
				p += ".list"
			}
			if name == "mrs" {
				p += ".mrs"
			}
			tbWrite(t, p, body, 0o600)
			if res := cmdMergeRules(sec, []string{p}, out, false); res.Code != 1 {
				t.Fatalf("%s must be rejected: (%d, %q)", name, res.Code, res.ErrText)
			}
		})
	}
	raw, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(raw), "keep.old.invalid") {
		t.Fatalf("old merged file must stay intact: %q %v", raw, err)
	}
}

// 5) pull_vps::test_update_vps_node_preserves_comments_other_nodes_and_sets_600
func TestTB_PullVPS_UpdatePreservesComments(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "secrets.yaml")
	tbPullSecrets(t, sec)
	newUUID := tbUuid("22222222", "2222", "4222", "8222", "222222222222")
	newPub := strings.Repeat("B", 43)
	payload := `{"server":"203.0.113.88","port":443,"uuid":"` + newUUID + `","public_key":"` + newPub + `","short_id":"0011223344556677","sni":"www.cloudflare.com"}`
	res := cmdUpdateVPSNode(strings.NewReader(payload), sec, "LAX", false)
	if res.Code != 0 {
		t.Fatalf("update-vps-node = (%d, %q)", res.Code, res.ErrText)
	}
	if strings.Contains(res.OutText, newUUID) || strings.Contains(res.OutText, newPub) {
		t.Fatalf("stdout leaks secrets: %q", res.OutText)
	}
	if !strings.Contains(res.OutText, "LAX") {
		t.Fatalf("stdout should name the node: %q", res.OutText)
	}
	if _, err := os.Stat(sec + ".bak"); err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{sec, sec + ".bak"} {
			st, err := os.Stat(p)
			if err != nil || st.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode = %v (%v), want 0600", p, st.Mode().Perm(), err)
			}
		}
	}
	raw, err := os.ReadFile(sec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "\r") {
		t.Fatalf("secrets.yaml must stay LF-only")
	}
	txt := string(raw)
	for _, want := range []string{
		"# Top comment preserved", "# Subscriptions comment preserved", "# VPS nodes comment preserved",
		`primary: "https://primary.example.invalid/sub"`, `server: "198.51.100.2"`,
		`server: "203.0.113.88"`, `port: "443"`, `uuid: "` + newUUID + `"`,
		`public_key: "` + newPub + `"`, `short_id: "0011223344556677"`, `sni: "www.cloudflare.com"`,
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("updated secrets missing %q", want)
		}
	}
	if _, err := ParseSecretsYAML(sec); err != nil {
		t.Fatalf("strict re-parse failed: %v", err)
	}
}

// 6) pull_vps::test_update_vps_node_rejects_invalid_or_missing_fields_without_modifying
func TestTB_PullVPS_RejectInvalidInputs(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "secrets.yaml")
	tbPullSecrets(t, sec)
	before, err := os.ReadFile(sec)
	if err != nil {
		t.Fatal(err)
	}
	newUUID := tbUuid("22222222", "2222", "4222", "8222", "222222222222")
	newPub := strings.Repeat("B", 43)
	bad := []string{
		"",
		"ssh: connect refused",
		"{truncated",
		`{"server":"203.0.113.1"}`,
		`{"server":"203.0.113.1","port":99999,"uuid":"` + newUUID + `","public_key":"` + newPub + `","short_id":"01020304","sni":"www.apple.com"}`,
		`{"server":"203.0.113.1","port":443,"uuid":"not-a-uuid","public_key":"` + newPub + `","short_id":"01020304","sni":"www.apple.com"}`,
	}
	for i, body := range bad {
		if res := cmdUpdateVPSNode(strings.NewReader(body), sec, "LAX", false); res.Code != 1 {
			t.Fatalf("input %d must fail: (%d, %q)", i, res.Code, res.ErrText)
		}
	}
	after, err := os.ReadFile(sec)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("rejected inputs must not modify secrets.yaml")
	}
}

// 7) pull_vps::test_update_vps_node_missing_secrets_file_fails_cleanly
func TestTB_PullVPS_MissingSecretsFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent.yaml")
	res := cmdUpdateVPSNode(strings.NewReader("{}"), missing, "LAX", false)
	if res.Code != 1 || !strings.Contains(res.ErrText, "secrets.example.yaml") {
		t.Fatalf("missing file = (%d, %q)", res.Code, res.ErrText)
	}
}

// 8) router_fusion::test_and_compound_rule_expansion_and_zero_file_providers
func TestTB_Router_AndCompoundExpansion(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "secrets.yaml")
	rulesF := filepath.Join(dir, "high_risk_custom.yaml")
	out := filepath.Join(dir, "standalone.yaml")
	tbWrite(t, sec, "\ncontroller_secret: \"MockCtrlSecret12345678\"\n"+
		"controller_bind: \"127.0.0.1:19090\"\n"+
		"proxy_bind: \"127.0.0.1\"\n"+
		"subscriptions:\n  primary: \"https://example.invalid/sub\"\n"+
		"vps_nodes:\n"+
		"  - name: \"LAX\"\n    region: \"US\"\n    server: \"us.example.invalid\"\n    port: \"443\"\n"+
		"    uuid: \""+tbUuid("33333333", "4444", "4444", "8666", "777777777777")+"\"\n"+
		"    sni: \"www.microsoft.com\"\n    public_key: \""+strings.Repeat("K", 43)+"\"\n    short_id: \"01234567\"\n"+
		"high_risk_domains:\n  - \"IP-CIDR,198.51.100.0/24,no-resolve\"\n", 0o600)
	tbWrite(t, rulesF, "payload:\n"+
		"  - \"AND,((DOMAIN-SUFFIX,bank.example.invalid),(DST-PORT,443))\"\n"+
		"  - \"DOMAIN-SUFFIX,pay.example.invalid\"\n", 0o600)
	if res := cmdExportFull(sec, tbMainTemplate(t), out, rulesF, false); res.Code != 0 {
		t.Fatalf("export-full = (%d, %q)", res.Code, res.ErrText)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	txt := string(raw)
	if err := assertNoFileProviders(txt); err != nil {
		t.Fatalf("file provider leaked: %v", err)
	}
	for _, forbidden := range []string{"landing_nodes:", "high_risk_custom:", "RULE-SET,high_risk_custom"} {
		if strings.Contains(txt, forbidden) {
			t.Fatalf("export must not contain %q", forbidden)
		}
	}
	for _, want := range []string{
		"- \"US-Self-Direct-LAX\"",
		"- \"US-Self-Relay-LAX\"",
		"- AND,((DOMAIN-SUFFIX,bank.example.invalid),(DST-PORT,443)),🔒 高风险定制",
		"- IP-CIDR,198.51.100.0/24,🔒 高风险定制,no-resolve",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("export missing %q", want)
		}
	}
}

// 9) router_fusion::test_assert_no_file_providers_catches_residual
func TestTB_Router_AssertNoFileProviders(t *testing.T) {
	bad := "rule-providers:\n  leak:\n    type: file\n    path: ./a.yaml\n"
	if err := assertNoFileProviders(bad); err == nil {
		t.Fatalf("residual type: file provider must be rejected")
	}
}

// 10) owrt_compat_fixes::test_provider_user_agent_injected_for_primary_and_backups
func TestTB_Owrt_ProviderUserAgent(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "secrets.yaml")
	land := filepath.Join(dir, "landing.yaml")
	cfg := filepath.Join(dir, "rendered.yaml")
	exp := filepath.Join(dir, "exported.yaml")
	tbWrite(t, sec, "\ncontroller_secret: \"OwrtCompatStrongSecret1234\"\n"+
		"controller_bind: \"127.0.0.1:9090\"\nproxy_bind: \"127.0.0.1\"\n"+
		"subscriptions:\n  primary: \"https://primary.example.invalid/sub\"\n"+
		"  backups:\n    - name: \"prpr\"\n      url: \"https://prpr.example.invalid/sub\"\n"+
		"vps_nodes:\n  - name: \"LAX\"\n    region: \"US\"\n    server: \"us.example.invalid\"\n    port: \"443\"\n"+
		"    uuid: \""+tbUuid("33333333", "4444", "4444", "8666", "777777777777")+"\"\n"+
		"    sni: \"www.microsoft.com\"\n    public_key: \""+strings.Repeat("K", 43)+"\"\n    short_id: \"01234567\"\n", 0o600)
	tpl := tbMainTemplate(t)
	if res := cmdRender(sec, tpl, land, cfg, false); res.Code != 0 {
		t.Fatalf("render = (%d, %q)", res.Code, res.ErrText)
	}
	if res := cmdExportFull(sec, tpl, exp, "", false); res.Code != 0 {
		t.Fatalf("export-full = (%d, %q)", res.Code, res.ErrText)
	}
	for _, path := range []string{cfg, exp} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		txt := string(raw)
		if !strings.Contains(txt, `find-process-mode: "off"`) {
			t.Fatalf("%s missing find-process-mode", path)
		}
		if strings.Contains(txt, "global-client-fingerprint:") {
			t.Fatalf("%s must not keep global-client-fingerprint", path)
		}
		if strings.Count(txt, `"clash-verge/v1.7.7"`) < 2 {
			t.Fatalf("%s missing provider User-Agent", path)
		}
	}
}
