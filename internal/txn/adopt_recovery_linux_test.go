// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

type failImport struct {
	*uciRec
	pkg string
}

func (f failImport) Run(ctx context.Context, name string, args []string, input []byte) ([]byte, []byte, int, error) {
	out, stderr, code, err := f.uciRec.Run(ctx, name, args, input)
	if name == "uci" && len(args) == 2 && args[0] == "import" && args[1] == f.pkg {
		code = 1
	}
	return out, stderr, code, err
}

func TestAdoptWindowGate(t *testing.T) {
	for _, reason := range []string{"window_failed", ReasonWindowRequired} {
		t.Run(reason, func(t *testing.T) {
			e, rec, req := adoptEngine(t)
			defer e.Close()
			if reason == "window_failed" {
				if err := os.MkdirAll(filepath.Join(e.EtcDir, "require-window"), 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				e.Env.RequireWindow = true
			}
			if rc := e.Adopt(context.Background(), req); rc != ExitErr || e.AdoptReason() != reason || len(rec.writes()) != 0 ||
				e.hasMarker("pending") || isFile(intent.Path(e.EtcDir)) || isFile(vault.Path(e.EtcDir)) || !isFile(req.Overwrite) {
				t.Fatalf("rc=%d reason=%s", rc, e.AdoptReason())
			}
		})
	}
}

func TestAdoptCutoverOutcome(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		keep bool
	}{{"success", ExitOK, true}, {"restored", ExitRestored, false}, {"unhealthy", ExitRestoreF, true}, {"signal", ExitSIGTERM, true}} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBareBox(t)
			_, rec, req := adoptEngine(t)
			rec.vals["openclash.config.enable_custom_dns"] = "1"
			e, log := b.engine(tc.code == ExitOK || tc.code == ExitSIGTERM)
			defer e.Close()
			e.Run = rec
			switch tc.code {
			case ExitRestoreF:
				e.Env.ProbeServiceCmd = "false"
			case ExitSIGTERM:
				e.commitHook = func() { e.tx.commitSig = "TERM" }
			}
			if rc := e.Adopt(context.Background(), req); rc != tc.code {
				t.Fatalf("rc=%d reason=%s %s", rc, e.AdoptReason(), log.text())
			}
			if isFile(intent.Path(b.etc)) != tc.keep || isFile(vault.Path(b.etc)) != tc.keep ||
				isFile(req.Overwrite+".homenet-disabled") != tc.keep || e.windowRequired() != tc.keep ||
				e.hasMarker("pending") != (tc.code == ExitRestoreF) || e.WindowConfirmed {
				t.Fatalf("unexpected post-cutover state %s", log.text())
			}
		})
	}
}

func TestAdoptRestoreRetainsPairUntilVerified(t *testing.T) {
	ctx := context.Background()
	b := newBareBox(t)
	_, rec, req := adoptEngine(t)
	e, log := b.engine(true)
	e.Run = rec
	if rc := e.Adopt(ctx, req); rc != ExitOK {
		t.Fatalf("initial adoption: rc=%d %s", rc, log.text())
	}
	e.Close()
	pair := func() [2]string { return [2]string{shaOf(t, intent.Path(b.etc)), shaOf(t, vault.Path(b.etc))} }
	want := pair()
	ref := markerRef(e.backup("adopt-last"))
	last := markerRef(e.backup("last"))
	for _, tc := range []struct {
		name, reason string
		code         int
	}{{"space", "space_failed", ExitErr}, {"corrupt", "backup_corrupt", ExitErr}, {"openclash", "restore_failed", ExitRestoreF},
		{"dhcp", "restore_failed", ExitRestoreF}, {"start", "restore_failed", ExitRestoreF}, {"health", "restore_unhealthy", ExitRestoreF},
		{"retry", "", ExitOK}} {
		t.Run(tc.name, func(t *testing.T) {
			r, log := b.engine(true)
			defer r.Close()
			r.Run = failImport{rec, tc.name}
			os.WriteFile(b.initLog, nil, 0600)
			rec.calls = nil
			switch tc.name {
			case "space":
				r.Env.MinFreeMiB = 1 << 30
			case "corrupt":
				man := filepath.Join(b.bdir, ref, "MANIFEST.sha256")
				saved := shaFile(t, man)
				defer os.WriteFile(man, []byte(saved), 0600)
				os.WriteFile(man, []byte(strings.Split(saved, "\n")[0]+"\n"), 0600)
			case "start":
				b.setInit("[ \"$1\" != start ]")
				defer b.setInit("exit 0")
			case "health":
				r.Env.ProbeServiceCmd = "false"
			}
			if rc := r.AdoptRestore(ctx); rc != tc.code || r.AdoptReason() != tc.reason {
				t.Fatalf("rc=%d reason=%s %s", rc, r.AdoptReason(), log.text())
			}
			if tc.code == ExitErr && (len(rec.writes()) > 0 || shaFile(t, b.initLog) != "") {
				t.Fatal("failed preflight stopped service or touched UCI")
			}
			if tc.name == "openclash" && strings.Contains(strings.Join(rec.calls, "\n"), "uci import dhcp") {
				t.Fatal("did not stop imports on failure")
			}
			if tc.code != ExitOK && (pair() != want || !isFile(req.Overwrite+".homenet-disabled") || !r.windowRequired()) {
				t.Fatal("original credentials, hook or window lost")
			}
			if tc.code == ExitRestoreF {
				if markerRef(r.backup("pending")) != ref || r.Rollback(ctx, last) != ExitRestoreF || r.Rollback(ctx, "") != ExitRestoreF {
					t.Fatal("a failed restore must retain its own target")
				}
			} else if r.hasMarker("pending") {
				t.Fatal("unexpected pending")
			}
			if tc.code == ExitOK && (isFile(intent.Path(b.etc)) || isFile(vault.Path(b.etc)) || r.windowRequired() || !isFile(req.Overwrite) || isFile(req.Overwrite+".homenet-disabled")) {
				t.Fatal("restore cleanup incomplete")
			}
		})
	}
}

func TestManualRollbackPinsChosenSnapshotBeforeStop(t *testing.T) {
	ctx := context.Background()
	b := newBox(t)
	old := b.liveSHAs()
	e, log := b.engine(true)
	if e.Apply(ctx) != ExitOK {
		t.Fatal(log.text())
	}
	ref := e.tx.snapBase
	other := filepath.Base(e.createSnapshot())
	if other == "." || other == ref || writeMarker(e.backup("last"), other) != nil {
		t.Fatal("second restore point not created")
	}
	e.Close()
	r, log := b.engine(true)
	r.Env.ProbeServiceCmd = "false"
	os.WriteFile(b.initLog, nil, 0600)
	b.setInit("cat '" + r.backup("pending") + "' >> '" + b.initLog + "'")
	if rc := r.Rollback(ctx, ref); rc != ExitRestoreF || markerRef(r.backup("pending")) != ref || !strings.HasPrefix(shaFile(t, b.initLog), "stop\n"+ref+"\n") {
		t.Fatal(log.text())
	}
	r.Close()
	a, log := b.engine(true)
	defer a.Close()
	os.WriteFile(b.initLog, nil, 0600)
	if a.Rollback(ctx, other) != ExitRestoreF || shaFile(t, b.initLog) != "" || markerRef(a.backup("pending")) != ref {
		t.Fatal("explicit rollback replaced an unfinished target")
	}
	if a.Rollback(ctx, "") != ExitOK || a.hasMarker("pending") || b.liveSHAs() != old {
		t.Fatal(log.text())
	}
}

func TestAdoptInvariantBeforeCommit(t *testing.T) {
	b := newBareBox(t)
	_, rec, req := adoptEngine(t)
	rec.vals["openclash.config.router_self_proxy"] = "1"
	rec.vals["openclash.config.enable_custom_dns"] = "1"
	e, log := b.engine(true)
	defer e.Close()
	e.Run = rec
	rc := e.Adopt(context.Background(), req)
	if rc != ExitRestored || isFile(intent.Path(b.etc)) || !isFile(req.Overwrite) || e.hasMarker("pending") {
		t.Fatalf("unverified adoption committed, exit %d: %s", rc, log.text())
	}
}

func TestAdoptPreexistingWindow(t *testing.T) {
	b := newBareBox(t)
	_, rec, req := adoptEngine(t)
	gate := filepath.Join(b.etc, "require-window")
	if os.MkdirAll(b.etc, 0700) != nil || os.WriteFile(gate, []byte("retained"), 0600) != nil {
		t.Fatal("gate")
	}
	e, _ := b.engine(true)
	e.Run, e.WindowConfirmed = rec, true
	if rc := e.Adopt(context.Background(), req); rc != ExitOK {
		t.Fatalf("confirmed window: %d", rc)
	}
	e.Close()
	r, _ := b.engine(true)
	defer r.Close()
	r.Run = rec
	if r.AdoptRestore(context.Background()) != ExitOK {
		t.Fatal("restore")
	}
	if data, err := os.ReadFile(gate); err != nil || string(data) != "retained" {
		t.Fatal("pre-existing gate lost")
	}
}

func TestAdoptSameNameRetry(t *testing.T) {
	b := newBareBox(t)
	_, rec, req := adoptEngine(t)
	src := strings.Replace(adoptSrc, "    type: http", "    path: ./proxy_provider/current.yaml\n    type: http", 1)
	req.Input.Config = []byte(strings.Replace(src, ".invalid/s", ".invalid/other", 1))
	if len(compiler.ProviderPaths(req.Input.Config, []byte(src), false)) != 0 {
		t.Fatal("a different running URL was trusted")
	}
	req.CachePaths = compiler.ProviderPaths(req.Input.Config, req.Input.Config, false)
	a := compiler.Adopt(req.Input)
	req.Confirm = a.Report["confirm"].(string)
	var id string
	for k := range a.Seeds {
		id = k
	}
	if id == "" || os.WriteFile(req.SourcePath, req.Input.Config, 0600) != nil {
		t.Fatal("provider fixture")
	}
	e, log := b.engine(true)
	e.Run = rec
	defer e.Close()
	live := filepath.Join(e.providerDir(), providerFile(id))
	old := "proxies:\n  - {name: old}\n"
	fresh := "proxies:\n  - {name: new}\n"
	if os.MkdirAll(e.providerDir(), 0700) != nil ||
		os.WriteFile(live, []byte(old), 0600) != nil ||
		os.WriteFile(filepath.Join(e.providerDir(), "current.yaml"), []byte(fresh), 0600) != nil {
		t.Fatal("seed")
	}
	if rc := e.Adopt(context.Background(), req); rc != ExitOK {
		t.Fatalf("retry %d %s", rc, log.text())
	}
	for path, want := range map[string]string{live: fresh, e.lkgFile("sub_"+id, "unbound"): old} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Fatal("same-name retry did not isolate the previous cache")
		}
	}
}
