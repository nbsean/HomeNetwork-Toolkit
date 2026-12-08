// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// v1.6.0 PR H: controller hot-reload (D-new, decision 5). A v4 apply whose
// new generation differs from the applied one only in the homenet-owned
// sections is applied by PUT /configs?force=true on the running core: no
// OpenClash stop/start, so dnsmasq is never restarted. The core PID must
// stay the same; on any failure the previous running copy is PUT back, and
// if that fails too the result is RESTORE_FAILED (never a silent restart).

// Reasons of the hot path.
const (
	ReasonHotRevertFailed = "hot_reload_revert_failed"
	ReasonHotReverted     = "hot_reload_reverted"
	ReasonWindowRequired  = "maintenance_window_required"
)

// hotState is what the hot path decided (nil = restart class).
type hotState struct {
	running string // the running copy the core was started with
	prev    []byte // its bytes before the reload
	next    []byte // the overlay
	pid     string
}

// hotPlan returns a hot plan when the staged generation may be hot-applied.
func (e *Engine) hotPlan(ctx context.Context) *hotState {
	if e.v4 == nil || e.Env.HotReloadOff || e.adopting {
		return nil
	}
	if _, err := compiler.Applied(e.v4Staging()); err != nil {
		return nil // first v4 apply (or adoption): restart class
	}
	prevGen, err1 := platform.ReadRegularFile(e.v4.target, 4<<20)
	nextGen, err2 := platform.ReadRegularFile(e.v4.staged.Config, 4<<20)
	if err1 != nil || err2 != nil || !compiler.HotReloadable(prevGen, nextGen) {
		return nil
	}
	if e.uciChanges(ctx) {
		return nil
	}
	id, tok := e.settleSample(ctx)
	if tok != "" || id.Cfg == "" {
		return nil
	}
	run, err := platform.ReadRegularFile(id.Cfg, 4<<20)
	if err != nil {
		return nil
	}
	ov, ok := compiler.Overlay(run, nextGen, e.uciGet(ctx, "openclash.config.auto_smart_switch") == "1")
	if !ok {
		return nil
	}
	return &hotState{running: id.Cfg, prev: run, next: ov, pid: id.PID}
}

// windowRequired: this router gates restart-class applies behind an
// explicit maintenance-window confirmation (env, or the marker file the
// adoption writes into the config directory).
func (e *Engine) windowRequired() bool {
	return e.Env.RequireWindow || isFile(e.etcDir()+"/require-window")
}

// uciChanges reports a managed key the apply would change.
func (e *Engine) uciChanges(ctx context.Context) bool {
	for _, kv := range uciManagedKeys {
		if e.uciGet(ctx, "openclash.config."+kv[0]) != e.uciValue(kv[0], kv[1]) {
			return true
		}
	}
	for _, kv := range e.smartUCI() {
		if e.uciGet(ctx, "openclash.config."+kv[0]) != kv[1] {
			return true
		}
	}
	return false
}

// hotApply runs the hot path; it returns the apply exit code.
func (e *Engine) hotApply(ctx context.Context, h *hotState) int {
	e.Log("[apply] 热重载：仅订阅 / 节点 / 策略组 / 规则变化，经控制器重新加载，不重启 OpenClash 与 dnsmasq")
	tmp := h.running + ".homenet-new"
	if platform.WritePrivateFile(tmp, h.next) != nil {
		return e.fail("热重载暂存文件写入失败，未做任何修改")
	}
	defer os.Remove(tmp)
	if !e.ctlReload(ctx, h.running, tmp) || !e.hotSettled(ctx, h, true) {
		e.Warn("热重载未通过检查，正在经控制器恢复上一份配置")
		if !e.ctlReload(ctx, h.running, h.running) || !e.hotSettled(ctx, h, false) {
			e.RecoveryReason = ReasonHotRevertFailed
			e.Err("热重载恢复失败：控制器不可用或恢复后检查未通过（不会自动重启 OpenClash，请手动检查）")
			return ExitRestoreF
		}
		e.RecoveryReason = ReasonHotReverted
		return ExitRestored
	}
	// keep the reloaded text as the running copy and publish the source, so a
	// later OpenClash restart regenerates the same configuration
	if platform.WritePrivateFile(h.running, h.next) != nil || !e.promoteV4() {
		e.Warn("热重载已生效，但写回配置文件失败；下次重启 OpenClash 前请重新执行生效")
	}
	e.v4Commit()
	e.Log("热重载完成：代理内核进程未变化（PID " + h.pid + "）")
	// v2.4.0: the caches the reloaded core runs on (nil on any error: no copy)
	e.saveLKG(runtime.SubNodeCounts(e.ctlBody(ctx, h.running, "/providers/proxies")))
	return ExitOK
}

// hotSettled checks the reloaded core: same PID, /version 200, the rule
// providers count of the loaded text, and (when strict) the drift verify.
func (e *Engine) hotSettled(ctx context.Context, h *hotState, strict bool) bool {
	for i := 0; i < 3; i++ {
		e.sleep(ctx, 2)
		id, tok := e.settleSample(ctx)
		if tok != "" || id.PID != h.pid {
			e.Warn("热重载后代理内核进程变化或不可见")
			return false
		}
		if e.ctlCall(ctx, h.running, "GET", "/version", "") == "200" && (!strict || e.ctlProviders(ctx, h.running) == strings.Count(string(h.next), "\n    behavior: ")) {
			return !strict || e.hotVerify(tmpOrRunning(h))
		}
	}
	return false
}

func tmpOrRunning(h *hotState) string { return h.running + ".homenet-new" }

// hotVerify is the drift verify of the reloaded text against the NEW staged
// generation (the promoted target is still the previous one here).
func (e *Engine) hotVerify(loaded string) bool {
	if fs := compiler.VerifyRuntime(e.v4.staged.Config, loaded, e.v4.mode, true); compiler.FailCodes(fs) != "" {
		e.Warn("RUNTIME_POLICY_DRIFT: 热重载后的配置与新代际偏离（字段: " + compiler.FailCodes(fs) + "）")
		return false
	}
	return true
}

// ctlReload asks the running core to load path (PUT /configs?force=true);
// the bearer travels on curl's stdin.
func (e *Engine) ctlReload(ctx context.Context, cfg, path string) bool {
	b, _ := json.Marshal(map[string]string{"path": path})
	out := e.ctlCall(ctx, cfg, "PUT", "/configs?force=true", string(b))
	return out == "204" || out == "200"
}

// ctlProviders counts the rule providers the core reports (-1 on error).
func (e *Engine) ctlProviders(ctx context.Context, cfg string) int {
	body := e.ctlBody(ctx, cfg, "/providers/rules")
	if body == "" {
		return -1
	}
	return strings.Count(body, `"behavior"`)
}

// ctlCall returns the HTTP status of one controller call.
func (e *Engine) ctlCall(ctx context.Context, cfg, method, path, data string) string {
	return statusOf(e.ctlRawT(ctx, cfg, method, path, data, 20))
}

// ctlCallT is ctlCall without a body and with a curl --max-time of sec.
func (e *Engine) ctlCallT(ctx context.Context, cfg, method, path string, sec int) string {
	return statusOf(e.ctlRawT(ctx, cfg, method, path, "", sec))
}

func statusOf(out string) string {
	if i := strings.LastIndexByte(out, '\n'); i >= 0 {
		return out[i+1:]
	}
	return ""
}

func (e *Engine) ctlBody(ctx context.Context, cfg, path string) string {
	out := e.ctlRaw(ctx, cfg, "GET", path, "")
	i := strings.LastIndexByte(out, '\n')
	if i < 0 || out[i+1:] != "200" {
		return ""
	}
	return out[:i]
}

func (e *Engine) ctlRaw(ctx context.Context, cfg, method, path, data string) string {
	return e.ctlRawT(ctx, cfg, method, path, data, 20)
}

func (e *Engine) ctlRawT(ctx context.Context, cfg, method, path, data string, sec int) string {
	if e.Ctl != nil { // test seam: "<body>\n<status>"
		return e.Ctl(method, path, data)
	}
	ep, tok := e.ProbeEnv(true).ResolveEndpoints(ctx, cfg)
	if tok != "" || ep.CtrlConnectHost == "" || ep.CtrlPort < 1 {
		return ""
	}
	head := "\n"
	if ep.Secret != "" {
		head = "Authorization: Bearer " + ep.Secret + "\n"
	}
	host := ep.CtrlConnectHost
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	args := []string{"-q", "-s", "--connect-timeout", "3", "--max-time", strconv.Itoa(sec), "--noproxy", "*", "-X", method,
		"--header", "@-", "--write-out", "\n%{http_code}"}
	if data != "" {
		args = append(args, "-H", "Content-Type: application/json", "--data-raw", data)
	}
	args = append(args, "--", "http://"+host+":"+strconv.Itoa(ep.CtrlPort)+path)
	out, _, _, _ := e.Run.Run(ctx, "curl", args, []byte(head))
	return strings.TrimRight(string(out), "\n")
}
