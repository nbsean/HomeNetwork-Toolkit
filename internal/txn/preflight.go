package txn

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

func (e *Engine) nonRootRefused() bool {
	return !e.Env.ApplyAllowNonroot && platform.EUID() != 0
}

// preflightFor is the locked v4 preflight; it binds the generation.
func (e *Engine) preflightFor(_ context.Context, md compiler.Mode) (string, bool) {
	if !e.applyV4Preflight(md) {
		return "", false
	}
	gid := e.v4.staged.Manifest.GenerationID
	e.GenerationOut = gid
	return gid, true
}

// corePrecheck ports run_core_precheck (homenet:264-296): `$CORE_BIN -d
// <dir> -t -f <cfg>` with the low-memory Go runtime knobs; staging configs
// are checked with private MRS copies and linked geo/subscription assets.
func (e *Engine) corePrecheck(ctx context.Context, cfg string) bool {
	if e.CorePrecheck != nil {
		return e.CorePrecheck(ctx, cfg)
	}
	if !isExecutable(e.Env.CoreBin) {
		return true
	}
	var key string
	var raw []byte
	dir := e.Env.OpenClashDir
	if strings.HasPrefix(cfg, compiler.PendingDir(e.v4Staging())+"/") {
		var err error
		raw, err = platform.ReadRegularFile(cfg, maxSeedBytes)
		if err != nil {
			return false
		}
		key = e.inputKey(ctx, raw)
		if e.reusePrecheck(raw, key) {
			e.Log("已核对生效配置、内核、订阅和规则摘要，复用近期成功的静态预检")
			return ctx.Err() == nil
		}
		cache := filepath.Join(compiler.PendingDir(e.v4Staging()), "precheck.sha256")
		if err := os.Remove(cache); err != nil && !os.IsNotExist(err) {
			return false
		}
		slot, lockErr := platform.LockHeavy(e.etcDir())
		for i := 0; i < 8 && lockErr == platform.ErrLocked && ctx.Err() == nil; i++ {
			e.sleep(ctx, 1)
			slot, lockErr = platform.LockHeavy(e.etcDir())
		}
		if lockErr != nil {
			e.Warn("规则检查占用资源，预检已暂停，请稍后重试")
			return false
		}
		defer slot.Close()
		if !e.waitPrecheckMemory(ctx) {
			return false
		}
		tmp, err := e.precheckDir()
		if err != nil {
			return false
		}
		defer e.releaseTemp(tmp)
		if !copyRuleCaches(e.Env.RuleDir, tmp, raw) {
			e.Warn("无法安全复制候选配置的规则缓存，请检查文件类型和大小（合计不超过 16 MiB）")
			return false
		}
		// Retire parsing and digest buffers before the packed core starts.
		debug.FreeOSMemory()
		dir = tmp
	}
	env := append(os.Environ(),
		"GOGC="+envOr("CORE_PRECHECK_GOGC", "10"),
		"GOMEMLIMIT="+envOr("CORE_PRECHECK_GOMEMLIMIT", "24MiB"),
		"GOMAXPROCS="+envOr("CORE_PRECHECK_GOMAXPROCS", "1"))
	child := ctx
	if raw != nil {
		var stop context.CancelFunc
		child, stop = watchPrecheck(ctx, readPressure)
		defer stop()
		if child.Err() != nil {
			e.Warn("内存余量不足，停止预检")
			return false
		}
	}
	if raw != nil {
		e.Log("[precheck:core] 正在校验候选配置")
	}
	start := time.Now()
	out, errb, code, err := platform.ExecRunner{Env: env}.Run(child, e.Env.CoreBin, []string{"-d", dir, "-t", "-f", cfg}, nil)
	if raw != nil {
		e.Log("precheck_core_ms=" + strconv.FormatInt(time.Since(start).Milliseconds(), 10))
	}
	if child.Err() != nil && ctx.Err() == nil {
		e.Warn("内存余量下降，已停止候选预检，现有配置未变")
		return false
	}
	e.passthrough(out, errb)
	if err != nil || code != 0 {
		return false
	}
	if key != "" && key == e.precheckKey(raw) {
		_ = platform.WritePrivateFile(filepath.Join(compiler.PendingDir(e.v4Staging()), "precheck.sha256"), []byte(key))
	}
	return true
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// precheckDir creates the homenet-precheck.* dir through the engine temp
// registry (CleanupTemps removes it if a signal ends the process before the
// caller's deferred releaseTemp runs).
func (e *Engine) precheckDir() (string, error) {
	return e.newTempDir("homenet-precheck.", e.fillPrecheckDir)
}

func (e *Engine) fillPrecheckDir(tmp string) {
	_ = os.Chmod(tmp, 0o700)
	// v4 sub_* caches live in proxy_provider/ and are linked under the
	// ./proxy_provider/ path the v4 config names; link only geo data
	// next to them.
	for _, d := range []string{"proxy_provider", "rule_provider"} {
		_ = os.MkdirAll(filepath.Join(tmp, d), 0o700)
	}
	link := func(src, dst string) {
		if _, err := os.Stat(src); err == nil {
			_ = os.Remove(dst)
			_ = os.Symlink(src, dst)
		}
	}
	for _, pat := range []struct{ glob, sub string }{
		{filepath.Join(e.Env.OpenClashDir, "*.mmdb"), ""}, {filepath.Join(e.Env.OpenClashDir, "*.dat"), ""},
		{filepath.Join(e.providerDir(), lkgGlob), "proxy_provider"},
	} {
		matches, _ := filepath.Glob(pat.glob)
		for _, f := range matches {
			link(f, filepath.Join(tmp, pat.sub, filepath.Base(f)))
		}
	}
}

// Leave headroom for the live core and precheck on swap-backed routers.
// Never assume missing counters mean zero memory.
func (e *Engine) waitPrecheckMemory(ctx context.Context) bool {
	return e.waitForHeadroom(ctx, func() bool {
		info, err := os.ReadFile("/proc/meminfo")
		return err == nil && lowPrecheckMemory(info)
	}, debug.FreeOSMemory)
}

func (e *Engine) waitForHeadroom(ctx context.Context, low func() bool, release func()) bool {
	if ctx.Err() != nil {
		return false
	}
	if !low() {
		return true
	}
	// Return the compiler's temporary heap once. Never purge system caches
	// or signal the running core. Recheck the same threshold before spawning.
	start := time.Now()
	release()
	defer func() { e.Log("precheck_wait_ms=" + strconv.FormatInt(time.Since(start).Milliseconds(), 10)) }()
	// Permit one idle GC cycle in the running core. Leave 45 seconds
	// of the 180 second sync deadline for compilation and the actual check.
	const attempts = 45
	for i := 0; i <= attempts; i++ {
		if ctx.Err() != nil {
			return false
		}
		if !low() {
			return true
		}
		if i == 0 {
			e.Warn("[precheck:wait] 可用内存与交换空间不足，等待内核回收（最多 135 秒）")
		}
		if i < attempts {
			e.sleep(ctx, 3)
		}
	}
	e.Warn("内存余量仍不足，取消本次预检，保留现有配置")
	return false
}

func precheckPressure(info []byte) (bool, bool) {
	v := map[string]int{}
	for _, line := range strings.Split(string(info), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[2] == "kB" {
			if n, err := strconv.Atoi(f[1]); err == nil {
				v[f[0]] = n
			}
		}
	}
	a, ok := v["MemAvailable:"]
	s, swap := v["SwapFree:"]
	if !ok || !swap {
		return false, false
	}
	total := v["SwapTotal:"]
	if total <= 0 {
		return a < 32*1024, a < 14*1024
	}
	// Swap isn't equivalent to RAM on compressed devices. Reserve headroom
	// before unpacking, then abort while a live core can still reclaim pages.
	low := a < 80*1024 && a+s < min(148*1024, 56*1024+total/2)
	critical := a < 32*1024 && s < min(48*1024, total/4) || a+s < min(64*1024, 16*1024+total/4)
	return low, critical
}

func lowPrecheckMemory(info []byte) bool {
	low, _ := precheckPressure(info)
	return low
}
func readPressure() bool {
	info, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return false
	}
	_, critical := precheckPressure(info)
	return critical
}

func watchPrecheck(parent context.Context, critical func() bool) (context.Context, context.CancelFunc) {
	child, stop := context.WithCancel(parent)
	if critical() {
		stop()
		return child, stop
	}
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-child.Done():
				return
			case <-t.C:
				if critical() {
					stop()
					return
				}
			}
		}
	}()
	return child, stop
}

// Never expose the running core's writable MRS caches to a candidate.
// Copy only referenced files, with a bound on private tmpfs usage.
func copyRuleCaches(src, tmp string, raw []byte) bool {
	if src == "" {
		return true
	}
	files, err := os.ReadDir(src)
	if err != nil {
		return os.IsNotExist(err)
	}
	left := 16 << 20
	for _, f := range files {
		name := f.Name()
		if !strings.HasSuffix(name, ".mrs") || !bytes.Contains(raw, []byte("./rule_provider/"+name+"\"")) {
			continue
		}
		n := platform.CopyRuleCache(filepath.Join(src, name), filepath.Join(tmp, "rule_provider", name), left)
		if n < 0 {
			return false
		}
		left -= n
	}
	return true
}

// passthrough forwards a child's captured streams unchanged (bash runs these
// children in the foreground without capturing).
func (e *Engine) passthrough(out, errb []byte) {
	if len(out) > 0 && e.Out != nil {
		e.Out(string(out))
	}
	e.stderrRaw(string(errb))
}
