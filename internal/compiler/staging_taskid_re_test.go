package compiler

import (
	"path/filepath"
	"testing"
)

// TaskGeneration rejects a malformed task id before touching the disk
// (hoisted reTaskID, same pattern as before).
func TestTaskGenerationRejectsMalformedID(t *testing.T) {
	if got := reTaskID.String(); got != `^t-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$` {
		t.Fatalf("reTaskID %q", got)
	}
	dir := t.TempDir()
	for _, id := range []string{"", "t-20261201T000000Z-0123456", "t-20261201T000000Z-0123456G", "../t-20261201T000000Z-01234567", "t-20261201T000000Z-01234567\n"} {
		if g, ok := TaskGeneration(dir, id); ok || g != "" {
			t.Errorf("%q accepted: %q", id, g)
		}
	}
	if _, ok := TaskGeneration(filepath.Join(dir, "absent"), "t-20261201T000000Z-01234567"); ok {
		t.Error("absent task record accepted")
	}
}
