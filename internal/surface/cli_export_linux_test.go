//go:build linux

package surface

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// cliBox is an isolated router tree driven through env seams; bash and Go
// run sequentially on the same tree so the printed paths are identical.
type cliBox struct {
	root, oc, sec, cfgDir, rule, bdir, secrets string
	env                                        []string
}

func cliTestSecrets() string {
	uuid := strings.Join([]string{"99999999", "1111", "4222", "8333", "444444444444"}, "-")
	return `controller_secret: "CliStrongSecret1234567"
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
    public_key: "` + strings.Repeat("G", 43) + `"
    short_id: "01234567"
high_risk_domains:
  - "DOMAIN-SUFFIX,risk.example.invalid"
`
}

func newCLIBox(t *testing.T) *cliBox {
	t.Helper()
	root := t.TempDir()
	b := &cliBox{root: root, oc: filepath.Join(root, "oc"), bdir: filepath.Join(root, "backups")}
	b.sec, b.cfgDir, b.rule = filepath.Join(b.oc, "sec_providers"), filepath.Join(b.oc, "config"), filepath.Join(b.oc, "rule_provider")
	b.secrets = filepath.Join(b.sec, "secrets.yaml")
	for _, d := range []string{b.sec, b.cfgDir, b.rule, b.bdir} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(b.secrets, []byte(cliTestSecrets()), 0o600)
	repo, _ := filepath.Abs(filepath.Join("..", ".."))
	b.env = []string{"OPENCLASH_DIR=" + b.oc, "BACKUP_DIR=" + b.bdir,
		"CORE_BIN=" + filepath.Join(root, "absent-core"),
		"MAIN_TPL=" + filepath.Join(repo, "openclash", "OpenClash-v3.1.2-Final.example.yaml"),
		"SECRETS_TPL=" + filepath.Join(repo, "openclash", "secrets.example.yaml")}
	return b
}

func verifiedHighRiskFor(b *cliBox) string {
	for _, kv := range b.env {
		k, v, _ := strings.Cut(kv, "=")
		os.Setenv(k, v)
		defer os.Unsetenv(k)
	}
	return verifiedHighRisk(platform.LoadCLIEnv())
}

// fileState is "absent" or "present\n" + the file bytes (golden-friendly).
func fileState(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return "absent"
	}
	return "present\n" + string(b)
}

// sameAsBashFile runs bash then Go on the same tree; streams, exit code and
// the produced file (when any) must be byte-identical.
func sameAsBashFile(t *testing.T, g *bashGolden, b *cliBox, out string, args ...string) {
	t.Helper()
	_ = os.Remove(out)
	bo, be, bc := bashRun(t, g, b.env, args...)
	bf := g.state(fmt.Sprintf("file %q", args), func() string { return fileState(out) })
	_ = os.Remove(out)
	gso, gse, gc := goRun(t, g, b.env, args...)
	gf := g.norm(fileState(out))
	if bo != gso || be != gse || bc != gc {
		t.Errorf("%q differs from bash:\nbash rc=%d out=%q err=%q\ngo   rc=%d out=%q err=%q", args, bc, bo, be, gc, gso, gse)
	}
	if bf != gf {
		t.Errorf("%q: exported file differs (bash %d bytes, go %d bytes)", args, len(bf), len(gf))
	}
	_, gerr := os.Stat(out)
	if gerr == nil {
		if st, _ := os.Stat(out); st.Mode().Perm() != 0o600 {
			t.Errorf("%q: export mode %v, want 0600", args, st.Mode().Perm())
		}
	}
}

// TestCLIExportMatchesBash: cmd_export (homenet:3161-3184) — default and
// explicit out path, --dry-run anywhere, missing secrets, and the
// staging-verified high-risk file taking precedence after a sync.
func TestCLIExportMatchesBash(t *testing.T) {
	b := newCLIBox(t)
	g := newBashGolden(t, b.root)
	def := filepath.Join(b.cfgDir, "OpenClash-v3.1.2-Export.yaml")
	explicit := filepath.Join(b.root, "x.yaml")
	sameAsBashFile(t, g, b, def, "export")
	sameAsBashFile(t, g, b, explicit, "export", explicit)
	sameAsBashFile(t, g, b, explicit, "--dry-run", "export", explicit)
	sameAsBashFile(t, g, b, explicit, "export", explicit, "--dry-run")
	os.WriteFile(filepath.Join(b.sec, "high_risk_custom.yaml"), []byte("payload:\n  - DOMAIN,live-hr.example.invalid\n"), 0o600)
	sameAsBashFile(t, g, b, explicit, "export", explicit)
	// The sync generation comes from the native CLI on both sides (sync
	// parity itself is pinned by txn TestSyncParityWithBashPython).
	if _, _, c := cliRun(t, b.env, "sync"); c != 0 {
		t.Fatalf("sync rc=%d", c)
	}
	sameAsBashFile(t, g, b, explicit, "export", explicit)
	if hr := verifiedHighRiskFor(b); hr == "" {
		t.Errorf("staging-verify found no verified high-risk file after sync")
	}
	os.Remove(b.secrets)
	sameAsBashFile(t, g, b, explicit, "export", explicit)
}
