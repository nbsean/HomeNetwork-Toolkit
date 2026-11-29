package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

func TestCheckSpaceAccounting(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("check-space uses linux statfs")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), make([]byte, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b"), make([]byte, 5000), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "c"), make([]byte, 9000), 0o600); err != nil {
		t.Fatal(err)
	}

	fs, err := platform.Statfs(dir)
	if err != nil {
		t.Fatal(err)
	}
	block := int64(fs.BlockSize)
	rounded := func(n int64) int64 { return ((n + block - 1) / block) * block }
	wantRequired := int64(2)*1024*1024 + rounded(1) + rounded(5000) + rounded(9000)

	res := cmdCheckSpace(dir, 1, []string{dir})
	if res.Code != 0 {
		t.Fatalf("check-space failed: %d %q", res.Code, res.ErrText)
	}
	want := "SPACE_OK required=" + itoa64(wantRequired) + " available="
	if !strings.HasPrefix(res.ErrText, want) {
		t.Fatalf("stderr = %q, want prefix %q", res.ErrText, want)
	}

	// A missing source path is ignored, an insufficient budget fails closed.
	res = cmdCheckSpace(dir, 1<<40, []string{dir, filepath.Join(dir, "missing")})
	if res.Code != 1 || !strings.Contains(res.ErrText, "快照空间不足") {
		t.Fatalf("insufficient-space result = (%d, %q)", res.Code, res.ErrText)
	}
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
