package txn

import (
	"os"
	"path/filepath"
	"testing"
)

// TestTC_MarkerRefStripsSpaceTabCRLF replaces the homenet half of
// tests/test_transaction_atomicity.py:1787,1789 (bash `LC_ALL=C tr -d
// ' \011\015\012'`, never a POSIX class): markerRef (txn.go:178) removes
// exactly space, TAB, CR and LF and nothing else, wherever they appear.
func TestTC_MarkerRefStripsSpaceTabCRLF(t *testing.T) {
	dir := t.TempDir()
	cases := []struct{ in, want string }{
		{"openclash-backup-1.tar.gz\n", "openclash-backup-1.tar.gz"},
		{" \topenclash-backup-2.tar.gz\r\n", "openclash-backup-2.tar.gz"},
		{"a b\tc\rd\ne", "abcde"},
		// Vertical tab, form feed, NBSP and other whitespace are NOT stripped
		// ([:space:] would remove \v and \f; busybox tr mishandles classes).
		{"x\vy\fz", "x\vy\fz"},
		{"n\u00a0m", "n\u00a0m"},
		{"", ""},
	}
	for i, c := range cases {
		p := filepath.Join(dir, "marker")
		if err := os.WriteFile(p, []byte(c.in), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := markerRef(p); got != c.want {
			t.Errorf("case %d: markerRef(%q) = %q, want %q", i, c.in, got, c.want)
		}
	}
	if got := markerRef(filepath.Join(dir, "absent")); got != "" {
		t.Errorf("missing marker = %q, want empty", got)
	}
}
