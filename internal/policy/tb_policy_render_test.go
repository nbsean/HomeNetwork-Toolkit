package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// T-B ports of the engine-reachable cases in tests/test_gist_landing_mode.py
// (2) and tests/test_multi_sub_fallback.py (3). The gist template LF/keyword
// case is a repository hygiene check (no engine behaviour) and is registered
// as T-A (python-only: repo hygiene) instead.

func tbRenderFixture(t *testing.T, secrets string) (tmp, sec, land, cfg string) {
	t.Helper()
	tmp = t.TempDir()
	sec = filepath.Join(tmp, "secrets.yaml")
	land = filepath.Join(tmp, "landing.yaml")
	cfg = filepath.Join(tmp, "rendered.yaml")
	tbWrite(t, sec, secrets, 0o600)
	return tmp, sec, land, cfg
}

func tbMainTemplate(t *testing.T) string {
	t.Helper()
	return filepath.Join(moduleRootForTest(t), "openclash", "OpenClash-v3.1.2-Final.example.yaml")
}

func tbMultiSubSecrets(subBlock string) string {
	uuid := strings.Join([]string{"99999999", "1111", "4222", "8333", "444444444444"}, "-")
	pub := strings.Repeat("G", 43)
	return `
controller_secret: "MultiSubStrongSecret123456"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"
` + subBlock + `
vps_nodes:
  - name: "LAX"
    region: "US"
    server: "us.example.invalid"
    port: "443"
    uuid: "` + uuid + `"
    sni: "www.microsoft.com"
    public_key: "` + pub + `"
    short_id: "01234567"
high_risk_domains:
  - "DOMAIN-SUFFIX,risk.example.invalid"
`
}

// 1) test_single_subscription_backward_compatible
func TestTB_MultiSub_SingleSubscriptionBackwardCompatible(t *testing.T) {
	_, sec, land, cfg := tbRenderFixture(t, tbMultiSubSecrets(`subscriptions:
  primary: "https://primary.example.invalid/sub"`))
	tpl := tbMainTemplate(t)
	if res := cmdRender(sec, tpl, land, cfg, false); res.Code != 0 {
		t.Fatalf("render = (%d, %q)", res.Code, res.ErrText)
	}
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	txt := string(body)
	for _, want := range []string{
		"airport_primary:",
		"  - name: \"🚀 机场跳板\"\n    type: url-test\n",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("rendered cfg missing %q", want)
		}
	}
	for _, forbidden := range []string{"✈️ 主力机场", "🛟 备用机场-"} {
		if strings.Contains(txt, forbidden) {
			t.Fatalf("single-subscription cfg must not contain %q", forbidden)
		}
	}
}

// 2) test_one_primary_two_backups_render_and_export_full
func TestTB_MultiSub_PrimaryTwoBackupsRenderAndExport(t *testing.T) {
	_, sec, land, cfg := tbRenderFixture(t, tbMultiSubSecrets(`subscriptions:
  primary: "https://primary.example.invalid/sub"
  backups:
    - name: "bak1"
      url: "https://bak1.example.invalid/sub"
    - name: "bak_2"
      url: "https://bak2.example.invalid/sub"
`))
	tpl := tbMainTemplate(t)
	if res := cmdRender(sec, tpl, land, cfg, false); res.Code != 0 {
		t.Fatalf("render = (%d, %q)", res.Code, res.ErrText)
	}
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	txt := string(body)
	for _, want := range []string{
		"airport_primary:",
		"airport_bak1:",
		"airport_bak_2:",
		"path: ./sec_providers/airport_bak1.yaml",
		"path: ./sec_providers/airport_bak_2.yaml",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("rendered cfg missing %q", want)
		}
	}
	expectedFB := "  - name: \"🚀 机场跳板\"\n" +
		"    type: fallback\n" +
		"    proxies:\n" +
		"      - \"✈️ 主力机场\"\n" +
		"      - \"🛟 备用机场-bak1\"\n" +
		"      - \"🛟 备用机场-bak_2\"\n"
	if !strings.Contains(txt, expectedFB) {
		t.Fatalf("fallback order block missing:\n%s", txt)
	}
	for _, want := range []string{
		"  - name: \"✈️ 主力机场\"\n    type: url-test\n",
		"  - name: \"🛟 备用机场-bak1\"\n    type: url-test\n",
		"  - name: \"🛟 备用机场-bak_2\"\n    type: url-test\n",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("provider group missing %q", want)
		}
	}

	exp := filepath.Join(t.TempDir(), "exported.yaml")
	if res := cmdExportFull(sec, tpl, exp, "", false); res.Code != 0 {
		t.Fatalf("export-full = (%d, %q)", res.Code, res.ErrText)
	}
	expBody, err := os.ReadFile(exp)
	if err != nil {
		t.Fatal(err)
	}
	expTxt := string(expBody)
	if err := assertNoFileProviders(expTxt); err != nil {
		t.Fatalf("export-full has file providers: %v", err)
	}
	for _, want := range []string{"airport_bak1:", "airport_bak_2:", expectedFB} {
		if !strings.Contains(expTxt, want) {
			t.Fatalf("exported cfg missing %q", want)
		}
	}
}

// 3) test_reject_invalid_backup_name_duplicate_primary_conflict_and_non_https
func TestTB_MultiSub_RejectInvalidBackups(t *testing.T) {
	badBlocks := map[string]string{
		"hyphen-name": `subscriptions:
  primary: "https://p.invalid/s"
  backups:
    - name: "bak-1"
      url: "https://b.invalid/s"`,
		"primary-conflict": `subscriptions:
  primary: "https://p.invalid/s"
  backups:
    - name: "Primary"
      url: "https://b.invalid/s"`,
		"duplicate-name": `subscriptions:
  primary: "https://p.invalid/s"
  backups:
    - name: "bak1"
      url: "https://b1.invalid/s"
    - name: "Bak1"
      url: "https://b2.invalid/s"`,
		"non-https": `subscriptions:
  primary: "https://p.invalid/s"
  backups:
    - name: "bak1"
      url: "http://b.invalid/s"`,
		"placeholder-url": `subscriptions:
  primary: "https://p.invalid/s"
  backups:
    - name: "bak1"
      url: "<INPUT_BACKUP_URL>"`,
	}
	tpl := tbMainTemplate(t)
	for name, block := range badBlocks {
		t.Run(name, func(t *testing.T) {
			_, sec, land, cfg := tbRenderFixture(t, tbMultiSubSecrets(block))
			if res := cmdRender(sec, tpl, land, cfg, true); res.Code != 1 {
				t.Fatalf("%s must fail validation: (%d, %q)", name, res.Code, res.ErrText)
			}
		})
	}
}

// 4) test_gist_landing_url_renders_http_provider_with_cache_and_export_full
func TestTB_GistLanding_HTTPProviderAndExport(t *testing.T) {
	gistURL := "https://gist.githubusercontent.com/exampleuser/0123456789abcdef/raw/gist-self-host.yaml"
	secrets := `
controller_secret: "GistModeStrongSecret123456"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"
gist_landing_url: "` + gistURL + `"
subscriptions:
  primary: "https://primary.example.invalid/sub"
`
	_, sec, land, cfg := tbRenderFixture(t, secrets)
	tpl := tbMainTemplate(t)
	if res := cmdRender(sec, tpl, land, cfg, false); res.Code != 0 {
		t.Fatalf("render = (%d, %q)", res.Code, res.ErrText)
	}
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	txt := string(body)
	for _, want := range []string{
		"  landing_nodes:\n    type: http\n",
		"    url: \"" + gistURL + "\"\n",
		"    path: ./sec_providers/landing_nodes.yaml\n",
		"    interval: 3600\n",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("rendered cfg missing %q", want)
		}
	}

	exp := filepath.Join(t.TempDir(), "exported.yaml")
	if res := cmdExportFull(sec, tpl, exp, "", false); res.Code != 0 {
		t.Fatalf("export-full = (%d, %q)", res.Code, res.ErrText)
	}
	expBody, err := os.ReadFile(exp)
	if err != nil {
		t.Fatal(err)
	}
	expTxt := string(expBody)
	if err := assertNoFileProviders(expTxt); err != nil {
		t.Fatalf("export-full has file providers: %v", err)
	}
	if !strings.Contains(expTxt, "    url: \""+gistURL+"\"\n") {
		t.Fatalf("exported cfg missing gist landing url")
	}
}

// 5) test_gist_landing_url_rejects_non_github_host_and_preserves_local_mode
func TestTB_GistLanding_RejectsNonGitHubAndKeepsLocalMode(t *testing.T) {
	tpl := tbMainTemplate(t)
	badSecrets := `
controller_secret: "GistModeStrongSecret123456"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"
gist_landing_url: "https://evil.example.invalid/raw/nodes.yaml"
subscriptions:
  primary: "https://primary.example.invalid/sub"
`
	_, badSec, badLand, badCfg := tbRenderFixture(t, badSecrets)
	if res := cmdRender(badSec, tpl, badLand, badCfg, true); res.Code != 1 {
		t.Fatalf("non-github gist host must be rejected: (%d, %q)", res.Code, res.ErrText)
	}

	uuid := strings.Join([]string{"22222222", "3333", "4444", "8555", "666666666666"}, "-")
	localSecrets := `
controller_secret: "LocalModeStrongSecret12345"
controller_bind: "127.0.0.1:9090"
proxy_bind: "127.0.0.1"
subscriptions:
  primary: "https://primary.example.invalid/sub"
vps_nodes:
  - name: "LAX"
    region: "US"
    server: "us.example.invalid"
    port: "443"
    uuid: "` + uuid + `"
    sni: "www.microsoft.com"
    public_key: "` + strings.Repeat("J", 43) + `"
    short_id: "01234567"
`
	_, localSec, localLand, localCfg := tbRenderFixture(t, localSecrets)
	if res := cmdRender(localSec, tpl, localLand, localCfg, false); res.Code != 0 {
		t.Fatalf("local-mode render = (%d, %q)", res.Code, res.ErrText)
	}
	body, err := os.ReadFile(localCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "  landing_nodes:\n    type: file\n") {
		t.Fatalf("local mode must stay type: file")
	}
}
