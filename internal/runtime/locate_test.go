package runtime

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestShlexSplitParity(t *testing.T) {
	cases := []struct {
		in   string
		want []string
		ok   bool
	}{
		{"/etc/openclash/clash -d /etc/openclash -f /x.yaml", []string{"/etc/openclash/clash", "-d", "/etc/openclash", "-f", "/x.yaml"}, true},
		{`a 'b c' "d \"e\"" f\ g`, []string{"a", "b c", `d "e"`, "f g"}, true},
		{`"x\y"`, []string{`x\y`}, true},
		{`'unterminated`, nil, false},
		{`a "b`, nil, false},
		{``, nil, true},
	}
	for _, c := range cases {
		got, ok := shlexSplit(c.in)
		if ok != c.ok || (ok && !reflect.DeepEqual(got, c.want)) {
			t.Errorf("shlexSplit(%q) = %q %v, want %q %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func procFixture(t *testing.T, oc, pid, stat, cfg string) string {
	t.Helper()
	root := t.TempDir()
	d := filepath.Join(root, pid)
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "cmdline"), []byte("/etc/openclash/core/clash_meta\x00-f\x00"+cfg+"\x00"), 0o644)
	if stat != "" {
		os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644)
	}
	return root
}

func TestLocateProcIdentityAndErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix paths")
	}
	oc := t.TempDir()
	cfg := filepath.Join(oc, "config", "a.yaml")
	os.MkdirAll(filepath.Dir(cfg), 0o755)
	os.WriteFile(cfg, []byte("mixed-port: 1\n"), 0o600)
	realCfg, _ := filepath.EvalSymlinks(cfg)
	ctx := context.Background()

	good := procFixture(t, oc, "5555", "5555 (clash_meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 112233 0 0\n", cfg)
	id, e := Locate(ctx, LocateEnv{OpenClashDir: oc, ProcRoot: good}, true, "")
	if e != "" || id != (CoreIdentity{"5555", "112233", realCfg}) {
		t.Fatalf("good: %v %q", id, e)
	}
	missing := procFixture(t, oc, "5555", "", cfg)
	if _, e := Locate(ctx, LocateEnv{OpenClashDir: oc, ProcRoot: missing}, true, ""); e != "runtime_core_stat_unreadable" {
		t.Fatalf("missing stat: %q", e)
	}
	bad := procFixture(t, oc, "5555", "5555 (clash_meta) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 badticks 0 0\n", cfg)
	if _, e := Locate(ctx, LocateEnv{OpenClashDir: oc, ProcRoot: bad}, true, ""); e != "runtime_core_stat_unreadable" {
		t.Fatalf("bad ticks: %q", e)
	}
	if _, e := Locate(ctx, LocateEnv{OpenClashDir: oc, ProcRoot: t.TempDir()}, true, ""); e != "runtime_config_path" {
		t.Fatalf("no core: %q", e)
	}
	outside := procFixture(t, oc, "5555", "5555 (c) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0\n", "/etc/passwd")
	if _, e := Locate(ctx, LocateEnv{OpenClashDir: oc, ProcRoot: outside}, true, ""); e != "runtime_config_outside_managed" {
		t.Fatalf("outside: %q", e)
	}
}

func TestIdentityUnchanged(t *testing.T) {
	exp := CoreIdentity{"5555", "112233", "/c"}
	same := func() (CoreIdentity, string) { return exp, "" }
	swapped := func() (CoreIdentity, string) { return CoreIdentity{"6666", "998877", "/c"}, "" }
	if e := IdentityUnchanged(same, exp); e != "" {
		t.Fatalf("same: %q", e)
	}
	if e := IdentityUnchanged(swapped, exp); e != "runtime_core_identity_changed" {
		t.Fatalf("swap: %q", e)
	}
	if e := IdentityUnchanged(swapped, CoreIdentity{"mock", "mock", "/c"}); e != "" {
		t.Fatalf("mock seam must pass: %q", e)
	}
	if e := IdentityUnchanged(same, CoreIdentity{"5555", "unknown", "/c"}); e != "runtime_core_stat_unreadable" {
		t.Fatalf("unknown ticks: %q", e)
	}
}
