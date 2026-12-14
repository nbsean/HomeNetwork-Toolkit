//go:build linux

package surface

import (
	"bytes"
	"encoding/json"

	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// cliRun runs this test image as the Go homenet CLI (see TestMain).
func cliRun(t *testing.T, env []string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(append(os.Environ(), "SURFACE_TEST_AS_HOMENET=1"), env...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	_ = cmd.Run()
	return o.String(), e.String(), cmd.ProcessState.ExitCode()
}

// TestCLIHelpAndUnknown: the help aliases, global flags in any position and
// the unknown-subcommand error.
func TestCLIHelpAndUnknown(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}, {"--dry-run", "help"}, {"help", "--non-interactive", "--dry-run"}} {
		if o, e, c := cliRun(t, nil, args...); c != 0 || o != cliUsage || e != "" {
			t.Fatalf("%q: rc=%d out=%q err=%q", args, c, o, e)
		}
	}
	for _, args := range [][]string{{"bogus"}, {"--dry-run", "bogus", "x"}, {"Help"}, {"init"}, {"export"}, {"pull-vps"}, {"__engine"}, {"diag"}, {"audit"}} {
		o, e, c := cliRun(t, nil, args...)
		name := args[0]
		if name == "--dry-run" {
			name = args[1]
		}
		if c != 1 || o != "" || e != "[homenet][ERR] 未知子命令: "+name+"（运行 ./homenet help 查看用法）\n" {
			t.Fatalf("%q: rc=%d out=%q err=%q", args, c, o, e)
		}
	}
	for _, gone := range []string{" init ", " export ", "vps deploy", "pull-vps", "import-v3", "secrets.yaml", "landing_nodes"} {
		if strings.Contains(cliUsage, gone) {
			t.Fatalf("help still mentions %q", gone)
		}
	}
}

// TestCLILocateCfg pins the __test_locate_cfg output format on the
// env-driven seams.
func TestCLILocateCfg(t *testing.T) {
	oc := t.TempDir()
	os.MkdirAll(filepath.Join(oc, "config"), 0o700)
	cfg := filepath.Join(oc, "config", "a.yaml")
	os.WriteFile(cfg, []byte("mixed-port: 7890\n"), 0o600)
	outside := filepath.Join(t.TempDir(), "b.yaml")
	os.WriteFile(outside, []byte("mixed-port: 7890\n"), 0o600)
	base := []string{"OPENCLASH_DIR=" + oc}
	o, _, c := cliRun(t, append(base, "RUNTIME_ACTIVE_CFG="+cfg), "__test_locate_cfg")
	if c != 0 || !strings.HasSuffix(o, "\tcfg="+cfg+"\n") || !strings.HasPrefix(o, "pid=") {
		t.Fatalf("inside: rc=%d %q", c, o)
	}
	if _, e, c := cliRun(t, append(base, "RUNTIME_ACTIVE_CFG="+outside), "__test_locate_cfg"); c != 1 || !strings.HasPrefix(e, "err=") {
		t.Fatalf("outside must be refused: rc=%d %q", c, e)
	}
}

// TestCLIBackupNative: list / verify / prune run natively (v2.0.0, no bash):
// list shows snapshots and markers, verify accepts an intact snapshot and
// rejects a tampered one, prune keeps the newest N and never a protected one.
func TestCLIBackupNative(t *testing.T) {
	b := newCLIBox(t)
	if o, _, c := cliRun(t, b.env, "backup", "list"); c != 0 || !strings.Contains(o, "暂无快照文件") {
		t.Fatalf("empty list: rc=%d %q", c, o)
	}
	snapRoot := filepath.Join(b.root, "sr")
	oc := filepath.Join(snapRoot, "etc", "openclash")
	cfg := filepath.Join(oc, "config", "HomeNet-v4.yaml")
	os.MkdirAll(filepath.Dir(cfg), 0o700)
	os.WriteFile(cfg, []byte("mixed-port: 7890\n"), 0o600)
	uci := filepath.Join(snapRoot, "etc", "config", "openclash")
	os.MkdirAll(filepath.Dir(uci), 0o700)
	os.WriteFile(uci, []byte("config openclash 'config'\n"), 0o600)
	var names []string
	for i := 0; i < 4; i++ {
		res := policy.CreateSnapshot(b.bdir, snapRoot, oc, 0, cfg, snapRoot)
		if res.Code != 0 {
			t.Fatalf("snapshot: %s", res.ErrText)
		}
		arch := strings.TrimSpace(res.OutText)
		mt := time.Now().Add(time.Duration(i-10) * time.Minute)
		os.Chtimes(arch, mt, mt)
		names = append(names, filepath.Base(arch))
	}
	os.WriteFile(filepath.Join(b.bdir, "last"), []byte(names[0]+"\n"), 0o600) // the oldest is protected
	o, _, c := cliRun(t, b.env, "backup", "list")
	if c != 0 || !strings.Contains(o, names[3]) || !strings.Contains(o, "受保护标记 [last] -> "+names[0]) {
		t.Fatalf("list: rc=%d %q", c, o)
	}
	if o, e, c := cliRun(t, b.env, "backup", "verify", names[3]); c != 0 {
		t.Fatalf("verify intact: rc=%d %q %q", c, o, e)
	}
	f, _ := os.OpenFile(filepath.Join(b.bdir, names[2]), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("x")
	f.Close()
	if _, e, c := cliRun(t, b.env, "backup", "verify", names[2]); c != 1 || !strings.Contains(e, "[safe-restore][ERR]") {
		t.Fatalf("verify tampered: rc=%d %q", c, e)
	}
	o, _, c = cliRun(t, b.env, "backup", "prune", "--keep", "2")
	if c != 0 || !strings.Contains(o, "受保护快照（pending/last 引用），跳过清理: "+names[0]) {
		t.Fatalf("prune: rc=%d %q", c, o)
	}
	// newest first: names[3], names[2] (tampered, still a .tar.gz), names[1], names[0];
	// keep 2 = names[3] + names[2]; names[0] protected (counted); names[1] removed
	for i, want := range []bool{true, false, true, true} {
		_, err := os.Stat(filepath.Join(b.bdir, names[i]))
		if (err == nil) != want {
			t.Fatalf("after prune %s present=%v want %v\n%s", names[i], err == nil, want, o)
		}
	}
	if _, _, c := cliRun(t, b.env, "backup", "prune", "--keep", "0"); c != 1 {
		t.Fatalf("--keep 0 must fail: rc=%d", c)
	}
	if _, e, c := cliRun(t, b.env, "backup", "bogus"); c != 1 || !strings.Contains(e, "用法: homenet backup") {
		t.Fatalf("usage: rc=%d %q", c, e)
	}
}

// TestCLIDoctorNetworkAndSecurity: the folded diag / audit sections.
func TestCLIDoctorNetworkAndSecurity(t *testing.T) {
	b := newCLIBox(t)
	os.Chmod(b.etc, 0o755)
	os.WriteFile(filepath.Join(b.etc, "secrets.yaml"), []byte("x"), 0o644)
	o, e, c := cliRun(t, b.env, "doctor", "--offline")
	all := o + e
	if c != 0 || !strings.Contains(all, "[网络] 默认路由与接口 MTU") || !strings.Contains(all, "已启用 --offline，跳过外网 TCP 443") {
		t.Fatalf("network: rc=%d %q", c, all)
	}
	if !strings.Contains(all, "权限为 755（要求 700）") || !strings.Contains(all, "文件权限过宽") || !strings.Contains(all, "[安全] 发现 2 项安全告警") {
		t.Fatalf("security: %q", all)
	}
	if _, e, c := cliRun(t, b.env, "doctor", "--bogus"); c != 1 || !strings.Contains(e, "用法: homenet doctor") {
		t.Fatalf("usage: rc=%d %q", c, e)
	}
}

func TestDefaultRouteAndMTU(t *testing.T) {
	d := t.TempDir()
	route := filepath.Join(d, "route")
	os.WriteFile(route, []byte("Iface\tDestination\tGateway \tFlags\nbr-lan\t0002A8C0\t00000000\t0001\nwan\t00000000\t0101A8C0\t0003\n"), 0o644)
	gw, dev, ok := defaultRoute(route)
	if !ok || gw != "192.168.1.1" || dev != "wan" {
		t.Fatalf("default route %q %q %v", gw, dev, ok)
	}
	for _, n := range []string{"lo", "eth0", "wan"} {
		os.MkdirAll(filepath.Join(d, "net", n), 0o755)
		os.WriteFile(filepath.Join(d, "net", n, "mtu"), []byte("1500\n"), 0o644)
	}
	if got := strings.Join(interfaceMTUs(filepath.Join(d, "net"), 8), ","); got != "eth0 mtu 1500,wan mtu 1500" {
		t.Fatalf("mtus %q", got)
	}
}

// TestCLISignalBeforeTransactionExits130 ports _homenet_on_signal: a SIGINT
// outside any transaction prints the bash warning and exits 130 (SIGTERM:
// 143), immediately, without waiting for the foreground child.
func TestCLISignalBeforeTransactionExits130(t *testing.T) {
	oc := t.TempDir()
	os.MkdirAll(filepath.Join(oc, "config"), 0o700)
	cfg := filepath.Join(oc, "config", "a.yaml")
	os.WriteFile(cfg, []byte("mixed-port: 7890\n"), 0o600)
	for sig, want := range map[syscall.Signal]int{syscall.SIGINT: 130, syscall.SIGTERM: 143} {
		cmd := exec.Command(os.Args[0], "probe")
		cmd.Env = append(os.Environ(), "SURFACE_TEST_AS_HOMENET=1", "OPENCLASH_DIR="+oc,
			"RUNTIME_ACTIVE_CFG="+cfg, "PROBE_SERVICE_CMD=sleep 20", "PROBE_ATTEMPTS=1")
		var e bytes.Buffer
		cmd.Stderr = &e
		cmd.WaitDelay = time.Second
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(400 * time.Millisecond)
		start := time.Now()
		cmd.Process.Signal(sig)
		cmd.Wait()
		name := map[syscall.Signal]string{syscall.SIGINT: "INT", syscall.SIGTERM: "TERM"}[sig]
		if c := cmd.ProcessState.ExitCode(); c != want || !strings.Contains(e.String(), "[homenet][WARN] 收到中断信号 SIG"+name+"，已清理临时文件并中止。") {
			t.Fatalf("%v: rc=%d err=%q", sig, c, e.String())
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("%v: exit took %v", sig, time.Since(start))
		}
	}
}

// Contract 3: every CLI JSON document carries the envelope (success and
// failure), never the removed error / detail keys.
func TestCLIJSONEnvelope(t *testing.T) {
	b := newCLIBox(t)
	bad := filepath.Join(b.root, "bad.json")
	os.WriteFile(bad, []byte("{not json"), 0o600)
	for _, args := range [][]string{{"intent", "show"}, {"secret", "list"}, {"intent", "validate", "--file", bad}, {"adopt", "preview", "--config", "/nonexistent"}} {
		o, _, _ := cliRun(t, b.env, args...)
		var m map[string]any
		if err := json.Unmarshal([]byte(o), &m); err != nil {
			t.Fatalf("%q: not JSON: %q", args, o)
		}
		env, ok := m["envelope"].(map[string]any)
		if !ok || env["v"] != float64(1) || env["ok"] != m["ok"] {
			t.Fatalf("%q: envelope %v (ok %v)", args, m["envelope"], m["ok"])
		}
		if m["ok"] == false && env["code"] != m["code"] {
			t.Fatalf("%q: envelope code %v, body %v", args, env["code"], m["code"])
		}
		for _, k := range []string{"error", "detail"} {
			if _, has := m[k]; has {
				t.Fatalf("%q: removed key %q present", args, k)
			}
		}
	}
}

// v2.0.0: the weekly data refresh line is homenet-owned (marker), installed
// once with a stable time, other lines untouched; remove leaves an opt-out
// marker; doctor reports it.
func TestCLICronInstallRemove(t *testing.T) {
	b := newCLIBox(t)
	tab := filepath.Join(b.root, "crontabs", "root")
	os.MkdirAll(filepath.Dir(tab), 0o755)
	os.WriteFile(tab, []byte("0 2 * * * echo other\n"), 0o600)
	env := append(append([]string{}, b.env...), "HOMENET_CRONTAB="+tab)
	for i := 0; i < 2; i++ {
		if _, e, c := cliRun(t, env, "cron", "install"); c != 0 {
			t.Fatalf("install %d: rc=%d %q", i, c, e)
		}
	}
	got, _ := os.ReadFile(tab)
	lines := strings.Split(strings.TrimSpace(string(got)), "\n")
	if len(lines) != 2 || lines[0] != "0 2 * * * echo other" || !strings.HasSuffix(lines[1], " * * 0 /usr/bin/homenet refresh >/dev/null 2>&1 # homenet-data-refresh") {
		t.Fatalf("crontab after install:\n%s", got)
	}
	if o, e, _ := cliRun(t, env, "cron", "status"); !strings.Contains(o+e, "已安装") {
		t.Fatalf("status: %q", o+e)
	}
	if o, e, _ := cliRun(t, env, "doctor", "--offline"); !strings.Contains(o+e, "[数据更新] 尚未运行 · 每周任务已安装") {
		t.Fatalf("doctor: %q", o+e)
	}
	if _, e, c := cliRun(t, env, "cron", "remove"); c != 0 {
		t.Fatalf("remove: rc=%d %q", c, e)
	}
	got, _ = os.ReadFile(tab)
	if string(got) != "0 2 * * * echo other\n" {
		t.Fatalf("crontab after remove: %q", got)
	}
	if _, err := os.Stat(filepath.Join(b.etc, "data-refresh-off")); err != nil {
		t.Fatalf("opt-out marker missing: %v", err)
	}
	if _, _, c := cliRun(t, env, "cron", "bogus"); c != 1 {
		t.Fatalf("usage rc=%d", c)
	}
}
