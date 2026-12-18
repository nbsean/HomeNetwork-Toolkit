// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

func TestCLITidyPreviewAndPair(t *testing.T) {
	b := newCfgBox(t)
	b.seed()
	for _, ref := range []string{"sub_a", "public_rules"} {
		b.ok("secret_set", map[string]any{"ref": ref, "type": "url", "value": "https://rules.example.invalid/" + ref + ".txt"})
	}
	doc := minimalIntent()
	set := func(id, ref string) any {
		return map[string]any{"id": id, "behavior": "domain", "format": "text", "url_ref": ref}
	}
	doc["rule_sets"] = []any{set("lan_mine", "sub_a"), set("first", "public_rules"), set("second", "public_rules")}
	rule := map[string]any{"type": "DOMAIN", "value": "private.invalid", "target": "DIRECT"}
	doc["custom_rules"] = []any{map[string]any{"type": "RULE-SET", "value": "lan_mine", "target": "DIRECT"}, rule, rule}
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": doc})
	mem := filepath.Join(b.root, "meminfo")
	if err := os.WriteFile(mem, []byte("MemTotal: 131072 kB\nMemAvailable: 23000 kB\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := &cliCfg{t: t, env: append(b.env, "HOMENET_PROC_MEMINFO="+mem)}
	old := dirDigest(t, b.etc)
	p, out, rc := c.run("tidy", "--json")
	assertCLINoCanary(t, "tidy", out)
	if rc != 0 || p["changed"] != true || p["applied"] != false || p["low_memory"] != true || p["partial"] != true ||
		p["delete_refs"] != float64(1) || strings.Contains(out, "https://") || old != dirDigest(t, b.etc) {
		t.Fatal("preview must be read-only, bounded and credential-free", rc, p)
	}
	out, _, rc = cliRun(t, c.env, "tidy", "--apply")
	if !strings.Contains(out, "homenet sync") || !strings.Contains(out, "homenet apply --generation <id>") || !strings.Contains(out, "--window") {
		t.Fatal("apply guidance missing", out)
	}
	if rc != 0 || !strings.Contains(out, `"revision": 2`) || !strings.Contains(out, `"applied": true`) || platform.PairPending(b.etc) || strings.Contains(out, "https://") {
		t.Fatal("pair not committed", rc)
	}
	st, code := loadVault(b.etc)
	if code != "" {
		t.Fatal(code)
	}
	cur, err := intent.Load(b.etc, st)
	_, pub := st.Cred("public_rules")
	_, sub := st.Cred("sub_a")
	if err != nil || !cur.Valid || cur.Revision != 2 || pub || !sub || len(cur.Doc["custom_rules"].([]any)) != 2 {
		t.Fatal("inconsistent credentials or rules")
	}
	sets := cur.Doc["rule_sets"].([]any)
	if len(sets) != 3 || sets[0].(map[string]any)["url_ref"] != "sub_a" || sets[1].(map[string]any)["url"] == nil || sets[2].(map[string]any)["url"] == nil {
		t.Fatal("shared credential moved or lost")
	}
	old = dirDigest(t, b.etc)
	if p, _, rc = c.run("tidy", "--apply", "--json"); rc != 0 || p["changed"] != false || old != dirDigest(t, b.etc) {
		t.Fatal("repeated apply must not write")
	}
}
