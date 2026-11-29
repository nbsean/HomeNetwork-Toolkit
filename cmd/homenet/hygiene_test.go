package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestRepoTextFilesHaveNoReplacementChar fails on any U+FFFD in a tracked
// text file: the trace of a lossy encoding round trip (T-C V2-2).
func TestRepoTextFilesHaveNoReplacementChar(t *testing.T) {
	root := moduleRoot(t)
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	exts := map[string]bool{".go": true, ".py": true, ".sh": true, ".yaml": true, ".yml": true, ".md": true,
		".json": true, ".js": true, ".htm": true, ".lua": true, ".tsv": true}
	bad := []byte("\xef\xbf\xbd")
	n := 0
	for _, rel := range strings.Split(string(out), "\x00") {
		if !exts[filepath.Ext(rel)] {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		n++
		if bytes.Contains(b, bad) {
			t.Errorf("%s: contains U+FFFD", rel)
		}
	}
	if n == 0 {
		t.Fatal("no tracked text files scanned")
	}
}
