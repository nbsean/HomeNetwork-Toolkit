package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// T-B ports (part 1) of tests/test_openclash_policy.py:
//   test_sensitive_list_parser_normalization_and_negative_rejections
//   test_render_and_export_full_single_multi_standalone_and_fail_on_missing_list
// The remaining four cases (rules order/fake-ip/DNS matchers, self-host split,
// inline landing role, private-AI preemption) are ported in the next increment.

func tbPolicySecrets(t *testing.T, path string, withBackup bool, highRisk []string) {
	t.Helper()
	uuid := strings.Join([]string{"33333333", "4444", "4444", "8666", "777777777777"}, "-")
	sub := "subscriptions:\n  primary: \"https://example.invalid/primary\"\n"
	if withBackup {
		sub += "  backups:\n    - name: \"bak1\"\n      url: \"https://example.invalid/bak1\"\n"
	}
	hr := ""
	if len(highRisk) > 0 {
		var b strings.Builder
		b.WriteString("high_risk_domains:\n")
		for _, r := range highRisk {
			b.WriteString("  - \"" + r + "\"\n")
		}
		hr = b.String()
	}
	txt := "controller_secret: \"PolicyTestStrongSecret123\"\n" +
		"controller_bind: \"127.0.0.1:9090\"\n" +
		"proxy_bind: \"127.0.0.1\"\n" +
		sub +
		"vps_nodes:\n" +
		"  - name: \"LAX\"\n" +
		"    region: \"US\"\n" +
		"    server: \"node.example.invalid\"\n" +
		"    port: \"443\"\n" +
		"    uuid: \"" + uuid + "\"\n" +
		"    sni: \"www.microsoft.com\"\n" +
		"    public_key: \"" + strings.Repeat("K", 43) + "\"\n" +
		"    short_id: \"01234567\"\n" +
		"personal_domains:\n" +
		"  - \"ddns.example.invalid\"\n" +
		hr
	tbWrite(t, path, txt, 0o600)
}

func TestTB_OpenclashPolicy_SensitiveListParser(t *testing.T) {
	tmp := t.TempDir()
	norm := filepath.Join(tmp, "norm.list")
	tbWrite(t, norm, "# comment\n\nDOMAIN, WWW.GOV.CN.\nDOMAIN,www.gov.cn\nDOMAIN-SUFFIX,BOC.CN.\nDOMAIN-SUFFIX,boc.cn\n", 0o600)
	got, err := loadDomesticSensitiveEntries(norm)
	if err != nil {
		t.Fatalf("normalized list rejected: %v", err)
	}
	want := [][2]string{{"DOMAIN", "www.gov.cn"}, {"DOMAIN-SUFFIX", "boc.cn"}}
	if len(got) != len(want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entries = %v, want %v", got, want)
		}
	}

	invalid := map[string]string{
		"empty_comments_only": "# only comments\n\n",
		"unknown_type":        "DOMAIN-KEYWORD,boc.cn\n",
		"missing_comma":       "DOMAIN www.boc.cn\n",
		"comma_injection":     "DOMAIN,www.boc.cn,PROXY\n",
		"empty_host":          "DOMAIN,\n",
		"scheme_in_host":      "DOMAIN,https://www.boc.cn\n",
		"path_in_host":        "DOMAIN,www.boc.cn/login\n",
		"ip_literal":          "DOMAIN,223.5.5.5\n",
		"bare_tld":            "DOMAIN-SUFFIX,cn\n",
	}
	for name, body := range invalid {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(tmp, name+".list")
			tbWrite(t, p, body, 0o600)
			if _, err := loadDomesticSensitiveEntries(p); err == nil {
				t.Fatalf("%s must be rejected", name)
			}
		})
	}
	if _, err := loadDomesticSensitiveEntries(filepath.Join(tmp, "does_not_exist.list")); err == nil {
		t.Fatalf("missing list must be rejected")
	}
}

func TestTB_OpenclashPolicy_RenderExportSingleMulti(t *testing.T) {
	tpl := tbMainTemplate(t)
	expectedNS := []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}
	for _, withBackup := range []bool{false, true} {
		name := "single"
		if withBackup {
			name = "multi"
		}
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), name)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			sec := filepath.Join(dir, "secrets.yaml")
			land := filepath.Join(dir, "landing.yaml")
			cfg := filepath.Join(dir, "rendered.yaml")
			exp := filepath.Join(dir, "exported.yaml")
			rulesF := filepath.Join(dir, "high_risk_custom.yaml")
			tbPolicySecrets(t, sec, withBackup, []string{"DOMAIN-SUFFIX,risk.example.invalid"})

			if res := cmdMergeRules(sec, nil, rulesF, false); res.Code != 0 {
				t.Fatalf("merge-rules = (%d, %q)", res.Code, res.ErrText)
			}
			if res := cmdRender(sec, tpl, land, cfg, false); res.Code != 0 {
				t.Fatalf("render = (%d, %q)", res.Code, res.ErrText)
			}
			if res := cmdExportFull(sec, tpl, exp, rulesF, false); res.Code != 0 {
				t.Fatalf("export-full = (%d, %q)", res.Code, res.ErrText)
			}

			docR := tbParseYAMLFile(t, cfg)
			docE := tbParseYAMLFile(t, exp)
			for label, doc := range map[string]map[string]any{"rendered": docR, "exported": docE} {
				if isTrueClass(doc["ipv6"]) {
					t.Fatalf("%s ipv6 must be false", label)
				}
				dns, ok := asMap(doc["dns"])
				if !ok {
					t.Fatalf("%s dns missing", label)
				}
				if isTrueClass(dns["ipv6"]) {
					t.Fatalf("%s dns.ipv6 must be false", label)
				}
			}
			if pyJSONEncodeSorted(docR["dns"]) != pyJSONEncodeSorted(docE["dns"]) {
				t.Fatalf("rendered/exported dns differ")
			}
			dns, _ := asMap(docR["dns"])
			if !equalStrings(toStrings(mustSlice(t, dns["proxy-server-nameserver"])), expectedNS) {
				t.Fatalf("proxy-server-nameserver = %v", dns["proxy-server-nameserver"])
			}
			rulesR := toStrings(mustSlice(t, docR["rules"]))
			rulesE := toStrings(mustSlice(t, docE["rules"]))
			if len(rulesR) < 6 || len(rulesE) < 6 || !equalStrings(rulesR[:6], rulesE[:6]) {
				t.Fatalf("first rules differ: %v vs %v", rulesR, rulesE)
			}

			for _, pOut := range []string{cfg, exp} {
				raw, err := os.ReadFile(pOut)
				if err != nil {
					t.Fatal(err)
				}
				for _, forbidden := range []string{"<INPUT_", "__INJECT_"} {
					if strings.Contains(string(raw), forbidden) {
						t.Fatalf("%s still contains %q", pOut, forbidden)
					}
				}
			}

			// Standalone export: no landing_nodes provider / high_risk_custom rule-provider.
			if provs, ok := asMap(docE["proxy-providers"]); ok {
				if _, found := provs["landing_nodes"]; found {
					t.Fatalf("exported yaml must not embed landing_nodes provider")
				}
			}
			if rprovs, ok := asMap(docE["rule-providers"]); ok {
				if _, found := rprovs["high_risk_custom"]; found {
					t.Fatalf("exported yaml must not embed high_risk_custom rule-provider")
				}
			}
		})
	}

	// Missing sensitive list must fail both render and export-full builds.
	sec := filepath.Join(t.TempDir(), "secrets.yaml")
	tbPolicySecrets(t, sec, false, nil)
	missing := filepath.Join(t.TempDir(), "absent.list")
	if _, _, _, err := BuildRenderedOutputs(sec, tpl, false, "", missing); err == nil {
		t.Fatalf("missing sensitive list must fail embed=false")
	}
	if _, _, _, err := BuildRenderedOutputs(sec, tpl, true, "", missing); err == nil {
		t.Fatalf("missing sensitive list must fail embed=true")
	}
}

func tbParseYAMLFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	node, err := parseYAMLNode(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	doc, ok := yamlNodeValue(node).(map[string]any)
	if !ok {
		t.Fatalf("%s is not a mapping", path)
	}
	return doc
}

func mustSlice(t *testing.T, v any) []any {
	t.Helper()
	arr, ok := asSlice(v)
	if !ok {
		t.Fatalf("expected sequence, got %T", v)
	}
	return arr
}
