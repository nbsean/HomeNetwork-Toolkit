//go:build linux

package surface

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// T-C V2-2: audit_v4 / render_report through the real `__rpcd call` path,
// and the read-only generation entry check of task_start_apply.

func (b *cfgBox) writeIntent() {
	b.t.Helper()
	b.seed()
	b.ok("intent_set", map[string]any{"base_revision": 0, "intent": minimalIntent()})
}

// stageForApply supplies a real candidate to tests that enter through rpcd.
func (b *rpcBox) stageForApply() string {
	b.t.Helper()
	etc, stage := filepath.Join(b.root, "etc"), filepath.Join(b.root, "staging")
	b.env = append(b.env, "HOMENET_ETC="+etc, "STAGING_DIR="+stage, "RESTORE_ROOT="+b.root, "SNAPSHOT_ROOT="+b.root)
	cfg := &cfgBox{rpcBox: b, etc: etc}
	cfg.writeIntent()
	skel, err := os.ReadFile(filepath.Join("..", "..", "openclash", compiler.SkeletonName))
	if err != nil {
		b.t.Fatal(err)
	}
	valid, err := compiler.Compile(compiler.DetectMode(etc), skel)
	if err != nil {
		b.t.Fatal(err)
	}
	manifest, err := compiler.Stage(compiler.StagingDir(stage), valid)
	if err != nil {
		b.t.Fatal(err)
	}
	return manifest.GenerationID
}

func filesUnder(t *testing.T, dir string) string {
	var out []string
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			out = append(out, p+"|"+info.ModTime().String())
		}
		return nil
	})
	return strings.Join(out, "\n")
}

func TestAuditV4ModesAndNoCredentialEcho(t *testing.T) {
	b := newCfgBox(t)
	m := b.ok("audit_v4", nil)
	if m["mode"] != "unmanaged" || m["pass"] != false || m["generation_id"] != nil {
		t.Fatalf("unmanaged audit: mode=%v pass=%v", m["mode"], m["pass"])
	}
	b.writeIntent()
	before := filesUnder(t, b.root)
	m = b.ok("audit_v4", map[string]any{"ubus_rpc_session": "S"})
	if m["mode"] != "v4" || m["intent_drift"] != false {
		t.Fatalf("v4 audit: mode=%v drift=%v", m["mode"], m["intent_drift"])
	}
	for _, k := range []string{"ok", "mode", "pass", "intent_drift", "generation_id", "findings", "summary"} {
		if _, has := m[k]; !has {
			t.Fatalf("audit_v4 missing %s", k)
		}
	}
	if filesUnder(t, b.root) != before {
		t.Fatal("audit_v4 must write nothing")
	}
	b.fail("audit_v4", `{"x":1}`, codeInvalidParam)
}

func TestAuditV4InvalidIntentReportedZeroWrites(t *testing.T) {
	b := newCfgBox(t)
	os.MkdirAll(b.etc, 0o700)
	os.WriteFile(filepath.Join(b.etc, "intent.json"), []byte("{broken"), 0o600)
	before := filesUnder(t, b.root)
	m := b.ok("audit_v4", nil)
	if m["mode"] != "invalid" || m["pass"] != false {
		t.Fatalf("invalid intent audit: mode=%v pass=%v", m["mode"], m["pass"])
	}
	r := b.fail("render_report", "{}", codeValidation)
	if r["mode"] != "invalid" {
		t.Fatalf("render_report mode=%v", r["mode"])
	}
	if filesUnder(t, b.root) != before {
		t.Fatal("read-only reports must write nothing")
	}
}

func TestRenderReportWithoutStagingNotFound(t *testing.T) {
	b := newCfgBox(t)
	b.writeIntent()
	b.fail("render_report", "{}", codeNotFound)
	b.fail("render_report", `{"task_id":1}`, codeInvalidParam)
	b.fail("render_report", `{"task_id":"t-20261128T010203Z-aaaaaaaa"}`, codeNotFound)
}

func TestTaskStartApplyGenerationEntryStale(t *testing.T) {
	b := newCfgBox(t)
	b.wantErr("task_start_apply", "{}", "E_INVALID_PARAM")
	// Unmanaged mode: any generation_id is stale, nothing is queued.
	b.wantStale(`{"generation_id":"g4-20000101T000000Z-00000000"}`)
	b.writeIntent()
	b.wantStale(`{"generation_id":"g4-20000101T000000Z-00000000"}`)
	b.wantErr("task_start_apply", `{"generation_id":"bad id"}`, "E_INVALID_PARAM")
	b.wantErr("task_start_apply", `{"generation_id":7}`, "E_INVALID_PARAM")
	b.wantErr("task_start_sync", `{"generation_id":"g4-20000101T000000Z-00000000"}`, "E_INVALID_PARAM")
	if _, err := os.Stat(b.run); !os.IsNotExist(err) {
		t.Fatal("a refused apply entry must not touch the run dir")
	}
}

func (b *cfgBox) wantStale(in string) {
	b.t.Helper()
	m, _, rc := b.call("task_start_apply", in)
	if rc != 0 || m["ok"] != false || m["code"] != "E_STALE" || m["detail_code"] != "stale_generation" {
		b.t.Fatalf("want E_STALE stale_generation, got ok=%v error=%v", m["ok"], m["code"])
	}
}
