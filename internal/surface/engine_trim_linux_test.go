//go:build linux

package surface

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestEngineRemovedSubcommandsNonZero (PR-G4 C5, ruling C4-a.2 / C4-e): the
// real binary entry `homenet __engine <removed>` exits non-zero with empty
// stdout for every removed subcommand and for unknown ones; `__engine` is not
// mentioned by the public help and is not an rpcd method.
func TestEngineRemovedSubcommandsNonZero(t *testing.T) {
	removed := []string{
		"merge-init", "validate-url", "gist-plan", "safe-fetch", "merge-rules",
		"render", "export-full", "list-nodes", "inspect-ports", "staging-publish",
		"staging-verify", "staging-promote", "staging-cleanup", "tx-write-state",
		"update-vps-node", "url-host", "url-encode", "json-field",
		"resolve-endpoints", "verify-runtime-policy", "no-such-command",
	}
	dir := t.TempDir()
	for _, sub := range removed {
		for _, extra := range [][]string{nil, {dir}, {dir, dir}, {dir, dir, dir, dir}} {
			args := append([]string{"__engine", sub}, extra...)
			cmd := exec.Command(os.Args[0], args...)
			cmd.Env = append(os.Environ(), "SURFACE_TEST_AS_HOMENET=1")
			var out, errb strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &errb
			err := cmd.Run()
			if err == nil || cmd.ProcessState.ExitCode() == 0 || out.Len() != 0 {
				t.Fatalf("__engine %s (+%d args) = (exit %d, stdout %q)", sub, len(extra), cmd.ProcessState.ExitCode(), out.String())
			}
			if !strings.Contains(errb.String(), "[secrets-engine][ERR] 参数错误: "+sub) {
				t.Fatalf("__engine %s stderr = %q", sub, errb.String())
			}
		}
	}
	if strings.Contains(cliUsage, "__engine") {
		t.Fatal("public help must not mention __engine")
	}
	for m := range rpcdSignatures() {
		if strings.Contains(m, "engine") {
			t.Fatalf("rpcd exposes %q", m)
		}
	}
}
