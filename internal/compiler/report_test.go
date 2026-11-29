package compiler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
)

func reportPaths(t *testing.T) (Paths, Mode) {
	etc := writeFixture(t, fixtureDoc())
	root := t.TempDir()
	p := Paths{Etc: etc, Staging: filepath.Join(root, "staging", "v4"), ConfigDir: filepath.Join(root, "config"),
		Share: repoRoot(t), RunDir: filepath.Join(root, "run")}
	return p, DetectMode(etc)
}

// assertNoCredential: no canary and nothing the redactor would change.
func assertNoCredential(t *testing.T, body map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	s := string(b)
	for _, c := range []string{canaryURLHost, canaryPass, canaryUUID(), "203.0.113.", "https:"} {
		if strings.Contains(s, c) {
			t.Fatalf("report carries credential content")
		}
	}
	if redact.Redact(s) != s {
		t.Fatal("report is not redact-identical")
	}
}

func TestAuditAndReportCarryNoCredentials(t *testing.T) {
	p, md := reportPaths(t)
	a := Audit(p)
	if a["mode"] != "v4" || a["pass"] != true {
		t.Fatalf("audit: %v", a)
	}
	assertNoCredential(t, a)
	man, err := Stage(p.Staging, mustCompile(t, md))
	if err != nil {
		t.Fatal(err)
	}
	r := Report(p, "")
	if r["generation_id"] != man.GenerationID || r["can_apply"] != true || r["compiler_version"] != Version {
		t.Fatalf("report: %v", r)
	}
	for _, k := range []string{"mode", "intent_sha256", "secrets_sha256", "report_sha256", "diff", "findings"} {
		if _, ok := r[k]; !ok {
			t.Fatalf("report missing %s", k)
		}
	}
	added := r["diff"].(map[string]any)["groups"].(map[string]any)["added"].([]string)
	if len(added) == 0 {
		t.Fatal("first generation must list added groups")
	}
	assertNoCredential(t, r)
	// staged config itself carries the credentials (only there).
	b, _ := os.ReadFile(filepath.Join(p.Staging, "generations", man.GenerationID, ConfigName))
	if !strings.Contains(string(b), canaryPass) {
		t.Fatal("staged config must carry the node credential")
	}
}

func TestReportStaleWhenIntentChanged(t *testing.T) {
	p, md := reportPaths(t)
	if _, err := Stage(p.Staging, mustCompile(t, md)); err != nil {
		t.Fatal(err)
	}
	doc := fixtureDoc()
	doc["general"].(map[string]any)["ipv6"] = false
	p.Etc = writeFixture(t, doc)
	r := Report(p, "")
	if r["can_apply"] != false || !codesOf(r["findings"].([]Finding))["stale_generation"] {
		t.Fatalf("stale report: %v", r)
	}
}

func TestAuditDetectsLiveDriftAndInvariantBreak(t *testing.T) {
	p, md := reportPaths(t)
	man, _ := Stage(p.Staging, mustCompile(t, md))
	s, err := VerifyStaged(p.Staging, man.GenerationID, md)
	if err != nil {
		t.Fatal(err)
	}
	target := ConfigPath(p.ConfigDir)
	if err := Promote(s, target); err != nil || MarkApplied(p.Staging, s) != nil {
		t.Fatal(err)
	}
	if a := Audit(p); a["pass"] != true || a["generation_id"] != man.GenerationID {
		t.Fatalf("clean audit: %v", a)
	}
	b, _ := os.ReadFile(target)
	bad := strings.Replace(string(b), `dialer-proxy: "🚀 标准前置"`, `dialer-proxy: "🛡️ 自建中转"`, 1)
	os.WriteFile(target, []byte(bad), 0o600)
	a := Audit(p)
	cs := codesOf(a["findings"].([]Finding))
	if a["pass"] != false || !cs["config_drift"] || !cs["i3_relay_dialer"] {
		t.Fatalf("drift audit: %v", a["findings"])
	}
	assertNoCredential(t, a)
}
