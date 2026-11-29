package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// PR-G4 C4 T-C rewrites of Python source/engine-internal assertions
// (blueprint §2.1.5 T-C, part 2 C4-a 5). Each test names the Python lines it
// replaces; tests/go_port_map.tsv carries the mapping.

// TestTC_DomesticSensitiveListPublicConstraints replaces
// tests/test_openclash_policy.py:189-193 (engine._load_domestic_sensitive_entries
// on the public list): at least 4 entries and none of the over-broad domains.
func TestTC_DomesticSensitiveListPublicConstraints(t *testing.T) {
	list := filepath.Join(moduleRootForTest(t), "openclash", "domestic-sensitive-direct.list")
	entries, err := loadDomesticSensitiveEntries(list)
	if err != nil {
		t.Fatalf("load %s: %v", list, err)
	}
	if len(entries) < 4 {
		t.Fatalf("public sensitive list has %d entries, want >= 4", len(entries))
	}
	domains := map[string]bool{}
	for _, e := range entries {
		domains[e[1]] = true
	}
	for _, forbidden := range []string{"qq.com", "weixin.qq.com", "gov.cn", "cn", "com", "aliyuncs.com", "qcloud.com"} {
		if domains[forbidden] {
			t.Errorf("public sensitive list must not contain %q", forbidden)
		}
	}
}

// TestTC_HardeningEngineInvariants replaces
// tests/test_hardening_blind_spots.py:445-461 (Python engine source / parser):
// the rendered self-host node carries support-x25519mlkem768: true, the strict
// parser rejects corrupt UTF-8, and YAML null / ~ scalars parse to "".
func TestTC_HardeningEngineInvariants(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(moduleRootForTest(t), "internal", "policy", "render_build.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `"      support-x25519mlkem768: true",`) {
		t.Error("render_build.go must emit support-x25519mlkem768: true for self-host nodes")
	}

	dir := t.TempDir()
	bad := filepath.Join(dir, "bad_utf8.yaml")
	if err := os.WriteFile(bad, []byte("\xff\xfeinvalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSecretsYAML(bad); err == nil {
		t.Error("corrupt UTF-8 secrets must be rejected by the strict parser")
	} else if _, ok := err.(*ValidationError); !ok {
		t.Errorf("corrupt UTF-8 error type = %T, want *ValidationError", err)
	}

	nul := filepath.Join(dir, "null_vals.yaml")
	if err := os.WriteFile(nul, []byte("controller_secret: null\ngist_landing_url: ~\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSecretsYAML(nul)
	if err != nil {
		t.Fatalf("null scalars: %v", err)
	}
	if parsed.ControllerSecret != "" || parsed.GistLandingURL != "" {
		t.Errorf("null scalars = (%q, %q), want empty", parsed.ControllerSecret, parsed.GistLandingURL)
	}
}
