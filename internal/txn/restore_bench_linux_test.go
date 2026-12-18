//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later
package txn

import (
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkRestoreRuleCache(b *testing.B) {
	root, backup := b.TempDir(), b.TempDir()
	const n = 4 << 20
	file := "rules.mrs"
	src, dst := filepath.Join(backup, file), filepath.Join(root, file)
	if err := os.WriteFile(src, make([]byte, n), 0600); err != nil {
		b.Fatal(err)
	}
	e := Engine{Warn: func(string) {}}
	e.Env.RuleDir = root
	old := ruleBackup{dir: backup, files: []string{file}}
	b.ReportAllocs()
	for b.Loop() {
		e.recoverRules(old)
		if st, err := os.Stat(dst); err != nil || st.Size() != n {
			b.Fatal("restore failed", err)
		}
		if err := os.Remove(dst); err != nil {
			b.Fatal(err)
		}
	}
}
