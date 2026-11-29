package main

import (
	"go/ast"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// PR-G4 C4 T-C: Go source-level invariants that replace Python assertions
// reading the bash `homenet` / sh rpcd handler source (blueprint §2.1.5 T-C;
// tests/go_port_map.tsv lists the replaced Python lines).

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(moduleRoot(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// stringLiterals returns every Go string literal value in non-test sources of
// the given package directories (or all of cmd/ and internal/ when empty).
func stringLiterals(t *testing.T, pkgPrefixes ...string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, sf := range collect(t) {
		if len(pkgPrefixes) > 0 && !hasAnyPrefix(sf.pkgPath, pkgPrefixes) {
			continue
		}
		ast.Inspect(sf.file, func(n ast.Node) bool {
			if bl, ok := n.(*ast.BasicLit); ok && bl.Kind.String() == "STRING" {
				if v, err := strconv.Unquote(bl.Value); err == nil {
					out[sf.path] = append(out[sf.path], v)
				}
			}
			return true
		})
	}
	return out
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if s == p || strings.HasPrefix(s, p+"/") {
			return true
		}
	}
	return false
}

// TestTC_NoRubyExec replaces tests/test_transaction_atomicity.py:3444-3448
// (bash homenet must not `require` non-core Ruby stdlib): Go code under cmd/
// and internal/ never execs ruby, so there is no Ruby dependency at all.
func TestTC_NoRubyExec(t *testing.T) {
	for path, lits := range stringLiterals(t, "cmd", "internal") {
		for _, v := range lits {
			if v == "ruby" || strings.HasSuffix(v, "/ruby") {
				t.Errorf("%s: string literal %q (Go must not exec ruby)", path, v)
			}
		}
	}
}

// TestTC_OwrtCompatSourceInvariants replaces
// tests/test_owrt_compat_fixes.py:137-142 (bash source greps).
func TestTC_OwrtCompatSourceInvariants(t *testing.T) {
	// pgrep pattern (homenet `pgrep -fa 'clash_meta|mihomo|/etc/openclash/clash'`).
	probe := readRepoFile(t, "internal/runtime/probe.go")
	if !strings.Contains(probe, `"pgrep", []string{"-fa", "clash_meta|mihomo|/etc/openclash/clash"}`) {
		t.Error("internal/runtime/probe.go: pgrep -fa 'clash_meta|mihomo|/etc/openclash/clash' missing")
	}
	// doctor counts by the Self-Direct- / Self-Relay- prefixes (grep -c).
	doctor := readRepoFile(t, "internal/surface/cli_doctor.go")
	for _, want := range []string{`grepCount(lf, "Self-Direct-")`, `grepCount(lf, "Self-Relay-")`} {
		if !strings.Contains(doctor, want) {
			t.Errorf("internal/surface/cli_doctor.go: %s missing", want)
		}
	}
	// Equivalent of assertNotIn("Self-Direct-Reality"/"Self-Relay-Reality"):
	// the doctor/CLI never counts or matches the legacy full names; only the
	// renderer (render.go DeriveNodeNames) may produce them as output.
	legacy := regexp.MustCompile(`Self-(Direct|Relay)-Reality`)
	for path, lits := range stringLiterals(t, "cmd", "internal") {
		if filepath.ToSlash(path) == "internal/policy/render.go" {
			continue
		}
		for _, v := range lits {
			if legacy.MatchString(v) {
				t.Errorf("%s: legacy node name literal %q outside the renderer", path, v)
			}
		}
	}
	// settle default 12 (homenet APPLY_SETTLE_SECS:-12).
	apply := readRepoFile(t, "internal/txn/apply.go")
	if !strings.Contains(apply, "settle := e.Env.ApplySettleSecs") || !strings.Contains(apply, `settle = "12"`) {
		t.Error("internal/txn/apply.go: APPLY_SETTLE_SECS default 12 missing")
	}
	wait := readRepoFile(t, "internal/runtime/probe_wait.go")
	if !strings.Contains(wait, "atoiDefault(settleRaw, 12)") {
		t.Error("internal/runtime/probe_wait.go: settle default 12 missing")
	}
}

// TestTC_RpcdJSONSingleEncoder replaces tests/test_luci_app_homenet.py:912-920
// (sh handler uses jshn, no hand-rolled JSON): rpcd output only goes through
// encoding/json in surface.writeJSON, and no surface rpcd file builds JSON by
// hand (no `{"ok":` / `{\"ok\":` literal fragments).
func TestTC_RpcdJSONSingleEncoder(t *testing.T) {
	for path, lits := range stringLiterals(t, "internal/surface") {
		base := filepath.Base(path)
		if base != "surface.go" && !strings.HasPrefix(base, "rpcd_") {
			continue
		}
		for _, v := range lits {
			compact := strings.ReplaceAll(v, " ", "")
			if strings.Contains(compact, `{"ok":`) || strings.Contains(compact, `{\"ok\":`) {
				t.Errorf("%s: hand-rolled JSON fragment %q", path, v)
			}
		}
	}
	src := readRepoFile(t, "internal/surface/surface.go")
	if !strings.Contains(src, "b, err := json.Marshal(v)") {
		t.Error("internal/surface/surface.go: writeJSON must encode with encoding/json")
	}
	if n := strings.Count(src, "os.Stdout.Write(b)"); n != 1 {
		t.Errorf("internal/surface/surface.go: os.Stdout.Write(b) count = %d, want exactly 1 (single JSON write)", n)
	}
}

// TestTC_RuntimeSnapshotsNoChecksum replaces
// tests/test_luci_app_homenet.py:624-626 (no sha256sum / snapshot_checksum in
// the handler): the rpcd `snapshots` implementation in internal/runtime never
// opens archives or hashes them.
func TestTC_RuntimeSnapshotsNoChecksum(t *testing.T) {
	banned := map[string]bool{"archive/tar": true, "compress/gzip": true, "crypto/sha256": true}
	seen := 0
	for _, sf := range collect(t) {
		if sf.pkgPath != "internal/runtime" {
			continue
		}
		seen++
		for _, imp := range sf.file.Imports {
			if p := strings.Trim(imp.Path.Value, `"`); banned[p] {
				t.Errorf("%s: internal/runtime must not import %q (snapshot listing reads names only)", sf.path, p)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no internal/runtime sources found")
	}
}
