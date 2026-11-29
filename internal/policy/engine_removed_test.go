package policy

import (
	"strings"
	"testing"
)

// removedEngineSubcommands are the 15 subcommands deleted from the production
// `__engine` in PR-G4 C5 (ruling C4-a.2 / C4-e).
var removedEngineSubcommands = []string{
	"merge-init", "validate-url", "gist-plan", "safe-fetch", "merge-rules",
	"render", "export-full", "list-nodes", "inspect-ports", "staging-publish",
	"staging-verify", "staging-promote", "staging-cleanup", "tx-write-state",
	"update-vps-node",
	// Go-only helpers of the G2 bash seam, also removed
	"url-host", "url-encode", "json-field", "resolve-endpoints", "verify-runtime-policy",
}

// TestRunEngineRejectsRemovedSubcommands: every removed subcommand exits
// non-zero through the production dispatcher, at any arity, and writes
// nothing to stdout.
func TestRunEngineRejectsRemovedSubcommands(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range removedEngineSubcommands {
		for n := 0; n <= 12; n++ {
			args := []string{sub}
			for i := 0; i < n; i++ {
				args = append(args, dir)
			}
			res := RunEngine(args, strings.NewReader(""))
			if res.Code == 0 || res.OutText != "" {
				t.Fatalf("RunEngine(%s, %d args) = (%d, %q)", sub, n, res.Code, res.OutText)
			}
			if res.ErrText != "[secrets-engine][ERR] 参数错误: "+sub+"\n" {
				t.Fatalf("RunEngine(%s, %d args) stderr = %q", sub, n, res.ErrText)
			}
		}
	}
	for _, args := range [][]string{{}, {"no-such-command"}, {"--dry-run"}, {"safe-restore", "a"}, {"create-snapshot", "a"}, {"check-space", "a", "notanint"}} {
		if res := RunEngine(args, nil); res.Code == 0 {
			t.Fatalf("RunEngine(%q) = 0", args)
		}
	}
}
