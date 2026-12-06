//go:build linux

package surface

import (
	"os"

	"path/filepath"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// cliBox is an isolated router tree driven through env seams (OpenClash,
// backup and homenet etc directories under one temp root).
type cliBox struct {
	root, oc, sec, cfgDir, rule, bdir, etc string
	env                                    []string
}

func newCLIBox(t *testing.T) *cliBox {
	t.Helper()
	root := t.TempDir()
	b := &cliBox{root: root, oc: filepath.Join(root, "oc"), bdir: filepath.Join(root, "backups"), etc: filepath.Join(root, "etc-homenet")}
	b.sec, b.cfgDir, b.rule = filepath.Join(b.oc, "sec_providers"), filepath.Join(b.oc, "config"), filepath.Join(b.oc, "rule_provider")
	for _, d := range []string{b.sec, b.cfgDir, b.rule, b.bdir, b.etc} {
		os.MkdirAll(d, 0o700)
	}
	repo, _ := filepath.Abs(filepath.Join("..", ".."))
	b.env = []string{"OPENCLASH_DIR=" + b.oc, "BACKUP_DIR=" + b.bdir, "HOMENET_ETC=" + b.etc, "HOMENET_SHARE_DIR=" + repo,
		"CORE_BIN=" + filepath.Join(root, "absent-core")}
	return b
}

// writeIntent stores a minimal valid vault + intent (one subscription, one
// direct self node) so the CLI box is a managed router.
func (b *cliBox) writeIntent(t *testing.T) {
	t.Helper()
	st, err := vault.Load(b.etc)
	if err != nil {
		t.Fatal(err)
	}
	st.Put("sub_a", vault.Cred{Type: vault.TypeURL, Value: "https://sub.example.invalid/x"}, "2026-01-01T00:00:00Z")
	st.Put("node_a", vault.Cred{Type: vault.TypeNode, Fields: map[string]string{"protocol": "anytls", "server": "203.0.113.9",
		"port": "443", "password": "SynthPw-cli-canary"}}, "2026-01-01T00:00:00Z")
	if err := vault.Save(b.etc, st); err != nil {
		t.Fatal(err)
	}
	res := intent.Validate(map[string]any{"schema_version": 1,
		"airports":   []any{map[string]any{"id": "s1", "role": "standard", "priority": 1, "subscription_ref": "sub_a"}},
		"self_nodes": []any{map[string]any{"id": "n1", "region": "HK", "node_ref": "node_a", "mode": "direct", "via": nil}},
	}, st)
	if len(res.Errors) > 0 {
		t.Fatalf("intent invalid: %v", res.Errors)
	}
	if err := intent.Save(b.etc, res.Doc, 1); err != nil {
		t.Fatal(err)
	}
}
