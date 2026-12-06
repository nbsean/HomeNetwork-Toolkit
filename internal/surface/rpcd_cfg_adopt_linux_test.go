//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.6.0 PR C: adopt_preview / `homenet adopt inspect|preview` read the
// active OpenClash config and a fixed set of UCI keys, write nothing, and
// return only the redacted report.

const adoptCanary = "adopt-canary.invalid"

type adoptBox struct {
	*cfgBox
	bin, uciLog, ocDir string
}

func newAdoptBox(t *testing.T, routerSelfProxy string) *adoptBox {
	c := newCfgBox(t)
	a := &adoptBox{cfgBox: c, bin: filepath.Join(c.root, "abin"), uciLog: filepath.Join(c.root, "uci.log"), ocDir: filepath.Join(c.root, "oc")}
	os.MkdirAll(filepath.Join(a.ocDir, "config"), 0o700)
	os.MkdirAll(filepath.Join(a.ocDir, "custom"), 0o700)
	os.MkdirAll(a.bin, 0o700)
	src := filepath.Join(a.ocDir, "config", "main.yaml")
	cfg := "mode: rule\nproxy-providers:\n  P1:\n    type: http\n    url: \"https://" + adoptCanary + "/s?token=x\"\n" +
		"proxy-groups:\n  - name: Proxies\n    type: select\n    proxies: [P1-NODE]\n  - name: P1-NODE\n    type: url-test\n    use: [P1]\n    filter: \"(?i)hk\"\n" +
		"rule-providers:\n  ai_set:\n    type: http\n    behavior: classical\n    format: text\n    url: \"https://" + adoptCanary + "/ai.txt\"\n" +
		"rules:\n  - RULE-SET,ai_set,Proxies\n  - DOMAIN-SUFFIX,private." + adoptCanary + ",DIRECT\n  - MATCH,Proxies\n"
	os.WriteFile(src, []byte(cfg), 0o600)
	// running copy with an injected provider
	os.WriteFile(filepath.Join(a.ocDir, "main.yaml"), []byte(strings.Replace(cfg, "rules:\n", "  oc-injected:\n    type: http\n    behavior: domain\n    url: \"https://"+adoptCanary+"/x\"\nrules:\n", 1)), 0o600)
	os.WriteFile(filepath.Join(a.ocDir, "custom", "ow.sh"), []byte("#!/bin/sh\n# comment\necho a\necho b\n"), 0o600)
	writeWebExec(t, filepath.Join(a.bin, "uci"), `#!/bin/sh
printf '%s\n' "$*" >> '`+a.uciLog+`'
case "$*" in
  "-q get openclash.config.config_path") echo '`+src+`';;
  "-q get openclash.config.router_self_proxy") echo `+routerSelfProxy+`;;
  "-q get openclash.config.enable_redirect_dns") echo 2;;
  "-q get openclash.config.enable_custom_dns") echo 1;;
  "-q get openclash.config.ipv6_enable") echo 1;;
  "-q show openclash") printf "openclash.d1=dns_servers\nopenclash.d1.enabled='1'\nopenclash.d2=dns_servers\nopenclash.d2.enabled='0'\n";;
  "-q get"*) exit 1;;
  *) echo "unexpected uci $*" >&2; exit 9;;
esac
`)
	a.env = append(a.env, "PATH="+a.bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOMENET_OC_DIR="+a.ocDir, "HOMENET_OC_OVERWRITE="+filepath.Join(a.ocDir, "custom", "ow.sh"))
	return a
}

func TestAdoptPreviewReadOnlyAndRedacted(t *testing.T) {
	a := newAdoptBox(t, "0")
	before := snapshotTree(t, a.root)
	m := a.ok("adopt_preview", map[string]any{})
	rep, _ := m["report"].(map[string]any)
	if rep == nil {
		t.Fatalf("adopt_preview %v", m)
	}
	b, _ := json.Marshal(rep)
	if strings.Contains(string(b), adoptCanary) || strings.Contains(string(b), "https://") {
		t.Fatal("report leaks a source URL or domain")
	}
	inv := rep["invariants"].(map[string]any)
	if inv["router_self_proxy_ok"] != true || rep["hooks"].(map[string]any)["custom_overwrite_lines"] != float64(2) ||
		rep["hooks"].(map[string]any)["custom_dns_servers"] != float64(1) {
		t.Fatalf("report %s", b)
	}
	if !strings.Contains(string(b), `"name":"oc-injected","status":"injected"`) {
		t.Fatalf("injected provider missing: %s", b)
	}
	for _, l := range strings.Split(strings.TrimSpace(readFileStr(a.uciLog)), "\n") {
		if !strings.HasPrefix(l, "-q get ") && l != "-q show openclash" {
			t.Fatalf("adopt_preview ran a non-read uci command: %q", l)
		}
	}
	if d := treeDiff(before, snapshotTree(t, a.root)); d != "" {
		t.Fatalf("adopt_preview wrote %s", d)
	}
}

// v2.0.0: router_self_proxy=1 (the stock OpenClash value) is kept and
// signed off, never a blocker.
func TestAdoptPreviewSelfProxySignoff(t *testing.T) {
	a := newAdoptBox(t, "1")
	rep := a.ok("adopt_preview", map[string]any{})["report"].(map[string]any)
	so, _ := json.Marshal(rep["signoff"])
	if rep["blockers"] != float64(0) || rep["invariants"].(map[string]any)["router_self_proxy_ok"] != false || !strings.Contains(string(so), "router_self_proxy_kept") {
		t.Fatalf("router_self_proxy=1 must be a sign-off: blockers=%v signoff=%s", rep["blockers"], so)
	}
}

func TestAdoptCLIInspectAndPreview(t *testing.T) {
	a := newAdoptBox(t, "0")
	for _, sub := range []string{"inspect", "preview"} {
		out, errOut, rc := cliRun(t, a.env, "adopt", sub)
		if rc != 0 || strings.Contains(out, adoptCanary) || !strings.Contains(out, `"confirm"`) {
			t.Fatalf("adopt %s rc=%d out=%s err=%s", sub, rc, out, errOut)
		}
	}
	if _, _, rc := cliRun(t, a.env, "adopt", "apply-now"); rc == 0 {
		t.Fatal("unknown adopt subcommand must fail")
	}
}

func readFileStr(p string) string { b, _ := os.ReadFile(p); return string(b) }

// snapshotTree maps every regular file under root to its content.
func snapshotTree(t *testing.T, root string) map[string]string {
	out := map[string]string{}
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			out[p] = string(b)
		}
		return nil
	})
	return out
}

// treeDiff names the first file added or changed (uci.log excluded).
func treeDiff(a, b map[string]string) string {
	for k, v := range b {
		if strings.HasSuffix(k, "uci.log") {
			continue
		}
		if old, ok := a[k]; !ok || old != v {
			return filepath.Base(filepath.Dir(k)) + "/" + filepath.Base(k)
		}
	}
	return ""
}

// v1.6.0 PR V: the reader feeds the self-hosted provider cache (by the running
// copy's provider path) into the adoption; a self-hosted provider with a
// cached vmess node is carried, not a blocker, and nothing secret is printed.
func TestAdoptPreviewReadsSelfHostedCache(t *testing.T) {
	a := newAdoptBox(t, "0")
	src := filepath.Join(a.ocDir, "config", "main.yaml")
	cfg := "mode: rule\nproxy-providers:\n  P1:\n    type: http\n    url: \"https://" + adoptCanary + "/s\"\n" +
		"  SELF:\n    type: http\n    url: \"https://" + adoptCanary + "/self\"\n    path: ./proxy_provider/self.yaml\n    override:\n      dialer-proxy: FRONT\n" +
		"proxy-groups:\n  - name: Proxies\n    type: select\n    proxies: [S, P1-NODE]\n  - name: S\n    type: fallback\n    use: [SELF]\n" +
		"  - name: FRONT\n    type: select\n    proxies: [P1-NODE]\n  - name: P1-NODE\n    type: url-test\n    use: [P1]\n    filter: \"(?i)hk\"\n" +
		"rules:\n  - MATCH,Proxies\n"
	os.WriteFile(src, []byte(cfg), 0o600)
	os.WriteFile(filepath.Join(a.ocDir, "main.yaml"), []byte(cfg), 0o600)
	os.MkdirAll(filepath.Join(a.ocDir, "proxy_provider"), 0o700)
	os.WriteFile(filepath.Join(a.ocDir, "proxy_provider", "self.yaml"), []byte("proxies:\n  - {name: \"US 01\", type: vmess, server: 198.51.100.99, port: 18080, uuid: "+strings.Join([]string{"11111111", "2222", "4333", "8444", "555555555555"}, "-")+", alterId: 0, cipher: auto, network: http, http-opts: {method: GET, path: [\"/secret-path\"]}}\n"), 0o600)
	rep := a.ok("adopt_preview", map[string]any{})["report"].(map[string]any)
	b, _ := json.Marshal(rep)
	if rep["blockers"] != float64(0) || strings.Contains(string(b), "198.51.100.99") || strings.Contains(string(b), "secret-path") || strings.Contains(string(b), "11111111") {
		t.Fatalf("report: %s", b)
	}
}
