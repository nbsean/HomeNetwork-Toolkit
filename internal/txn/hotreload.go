// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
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
	changed bool
	running string // the running copy the core was started with
	prev    []byte // its bytes before the reload
	next    []byte // the overlay
	pid     string
	loaded  string
	source  string // digest of the durable pre-reload configuration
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
	e.oldSubs, e.newSubs = subscriptionSources(prevGen), subscriptionSources(nextGen)
	return &hotState{source: platform.SHA256Hex(prevGen), changed: !bytes.Equal(prevGen, nextGen), running: id.Cfg, prev: run, next: ov, pid: id.PID}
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
	var snap string
	if h.changed {
		snap = e.createSnapshot()
		if snap == "" {
			return e.fail("热重载前无法创建可恢复快照，已中止，未修改现网")
		}
	}
	h.loaded = h.running
	if !platform.MatchesPrivateFile(h.running, h.next) {
		h.loaded = h.running + ".homenet-new"
		if platform.WritePrivateFile(h.loaded, h.next) != nil {
			return e.fail("热重载暂存文件写入失败，未做任何修改")
		}
		defer os.Remove(h.loaded)
	}
	backup := e.protectRules(ctx, h)
	if backup.dir != "" {
		defer e.releaseTemp(backup.dir)
	}
	logStart, _ := os.Lstat("/tmp/openclash.log")
	defer e.sourceWarnings(logStart)
	// Prepare the rollback point before touching the controller. Reuse the
	// same marker as a restart so disk pressure cannot strand an older last.
	if snap != "" && writeMarker(e.backup("pending"), filepath.Base(snap)) != nil {
		return e.fail("热重载前无法登记回滚点，未修改现网")
	}
	ready := len(e.newSubs) == len(e.v4Airports()) && e.alignSubscriptions(e.oldSubs, e.newSubs)
	if ready {
		e.restoreLKGIfBroken(e.newSubs)
	}
	sent := ready && e.ctlReload(ctx, h.running, h.loaded)
	valid := sent && e.hotSettled(ctx, h, true)
	if valid && !e.recoverNetwork(ctx, h, h.next) {
		e.NetworkIssue = "egress_dns"
		valid = false
	}
	var nodes map[string]int
	if valid {
		nodes = runtime.SubNodeCounts(e.ctlBody(ctx, h.running, "/providers/proxies"))
		valid = e.replacementsReady(nodes)
	}
	// A source transition changes the meaning of the fixed provider
	// filenames. Do not finish the transaction with B's cache and A's
	// on-disk URL. A non-provider write failure keeps the old warning
	// behaviour and never reloads a healthy unchanged subscription.
	written := valid && platform.WritePrivateIfChanged(h.running, h.next) == nil && e.promoteV4()
	revertWrite := valid && !written && !maps.Equal(e.oldSubs, e.newSubs)
	if !valid || revertWrite {
		if revertWrite {
			e.Warn("订阅来源变更未写回，正在恢复原配置及缓存")
		} else if !ready {
			e.Warn("订阅缓存来源切换失败，保留原配置")
		} else if !sent {
			e.NetworkIssue = "reload_request"
			e.Warn("热重载请求失败，正在经控制器恢复上一份配置")
		} else {
			e.Warn("热重载后检查失败，正在经控制器恢复上一份配置")
		}
		e.recoverRules(backup)
		// Include newly added slots in the undo. An existing owner
		// marker identifies any partially prepared replacement.
		old := e.oldSubs
		if !maps.Equal(old, e.newSubs) {
			old = maps.Clone(old)
			for name := range e.newSubs {
				if _, ok := old[name]; !ok {
					old[name] = ""
				}
			}
		}
		if !e.alignSubscriptions(old, e.oldSubs) {
			e.RecoveryReason = ReasonHotRevertFailed
			e.Err("无法安全恢复原订阅缓存，请检查存储状态")
			return ExitRestoreF
		}
		e.restoreLKGIfBroken(e.oldSubs)
		if revertWrite {
			sum, err := policy.SHA256File(e.v4.target)
			if err != nil || sum != h.source || platform.WritePrivateIfChanged(h.running, h.prev) != nil {
				e.RecoveryReason = ReasonHotRevertFailed
				e.Err("原订阅配置写回未确认，已保留本次回滚点，请先恢复")
				return ExitRestoreF
			}
		}
		if ready && (!e.ctlReload(ctx, h.running, h.running) || !e.hotSettled(ctx, h, false)) {
			e.RecoveryReason = ReasonHotRevertFailed
			e.Err("热重载恢复失败：控制器不可用或恢复后检查未通过（不会自动重启 OpenClash，请手动检查）")
			return ExitRestoreF
		}
		if ready {
			e.recoverNetwork(ctx, h, h.prev)
		}
		if snap != "" {
			e.finishMarkers("")
		}
		e.RecoveryReason = ReasonHotReverted
		return ExitRestored
	}
	// keep the reloaded text as the running copy and publish the source, so a
	// later OpenClash restart regenerates the same configuration
	if !written {
		e.PersistenceIssue = "write"
		e.Warn("热重载已生效，但写回配置文件失败；下次重启 OpenClash 前请重新执行生效")
		if snap != "" {
			e.finishMarkers("")
		}
	} else {
		e.v4Commit()
		if snap != "" {
			e.finishMarkers(filepath.Base(snap))
			if e.RollbackIssue == "" {
				e.prune(e.Env.KeepSnapshots)
			}
		}
	}

	e.Log("热重载完成：代理内核进程未变化（PID " + h.pid + "）")
	// v2.4.0: the caches the reloaded core runs on (nil on any error: no copy)
	e.providerWarnings(nodes)
	// Preserve the last committed provider backup on a partial publish.
	if e.PersistenceIssue == "" || e.PersistenceIssue == "cleanup" {
		e.saveLKG(nodes, e.newSubs)
	}
	if e.PersistenceIssue == "" && e.RollbackIssue == "" {
		e.trimSubscriptions()
	}
	return ExitOK
}

// hotSettled checks the reloaded core: same PID, /version 200, the rule
// provider names and non-empty rules of the loaded text, and (when strict) the drift verify.
func (e *Engine) hotSettled(ctx context.Context, h *hotState, strict bool) bool {
	raw := h.prev
	if strict {
		raw = h.next
	}
	names := ruleNames(raw)
	for i := 0; i < 3; i++ {
		e.sleep(ctx, 2)
		id, tok := e.settleSample(ctx)
		if tok != "" || id.PID != h.pid {
			e.NetworkIssue = "core_changed"
			e.Warn("热重载后代理内核进程变化或不可见")
			return false
		}
		if e.ctlCall(ctx, h.running, "GET", "/version", "") != "200" {
			if strict {
				e.NetworkIssue = "controller"
			}
			continue
		}
		if missing := missingRule(names, e.ctlBody(ctx, h.running, "/providers/rules")); missing != "" {
			if strict {
				e.NetworkIssue = "rule_provider"
			}
			if i == 2 {
				e.missingRuleWarning(missing)
			}
			continue
		}
		if strict {
			e.NetworkIssue = ""
			if !e.hotVerify(h.loaded) {
				e.NetworkIssue = "policy_drift"
				return false
			}
		}
		return true
	}
	return false
}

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

func ruleNames(raw []byte) []string {
	root, err := policy.ParseBoundedYAML(raw, policy.MaxRuntimePolicyBytes, policy.MaxYAMLAliases)
	if err != nil || root.Kind != policy.YMap {
		return nil
	}
	for i, key := range root.Keys {
		if key == "rule-providers" && root.Vals[i].Kind == policy.YMap {
			return root.Vals[i].Keys
		}
	}
	return nil
}

// A different non-empty set must not mask a missing provider. OpenClash may
// inject additional providers, so check the required subset in both directions of apply.
func rulesLoaded(names []string, body string) bool { return missingRule(names, body) == "" }
func missingRule(names []string, body string) string {
	var response struct {
		Providers map[string]struct{ RuleCount int }
	}
	if len(names) == 0 || json.Unmarshal([]byte(body), &response) != nil || len(response.Providers) == 0 {
		return "?"
	}
	for _, name := range names {
		if response.Providers[name].RuleCount <= 0 {
			return name
		}
	}
	return ""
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
	out, _ := e.ctlResponse(ctx, cfg, method, path, data, sec)
	return out
}

func (e *Engine) ctlResponse(ctx context.Context, cfg, method, path, data string, sec int) (string, bool) {
	if e.Ctl != nil { // test seam: "<body>\n<status>"
		return e.Ctl(method, path, data), ctx.Err() == context.DeadlineExceeded
	}
	ep, tok := e.ProbeEnv(true).ResolveEndpoints(ctx, cfg)
	if tok != "" || ep.CtrlConnectHost == "" || ep.CtrlPort < 1 {
		return "", ctx.Err() == context.DeadlineExceeded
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
	out, _, rc, _ := e.Run.Run(ctx, "curl", args, []byte(head))
	return strings.TrimRight(string(out), "\n"), rc == 28 || ctx.Err() == context.DeadlineExceeded
}
