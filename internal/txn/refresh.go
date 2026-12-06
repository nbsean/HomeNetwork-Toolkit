// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// v2.0.0 data refresh: GeoIP / GeoSite (and, on a Smart core with
// general.smart_lightgbm, the LightGBM model) are refreshed through the
// running core's controller (POST /configs/geo, POST /upgrade/lgbm). The
// core downloads through its own routing rules and reloads in place: no
// OpenClash restart, the core PID must not change. One attempt only: a
// failure (no working exit, controller down) is logged and recorded, the
// existing files stay as they are, and nothing retries until the next run.

// Data refresh step results.
const (
	RefreshOK      = "ok"
	RefreshFailed  = "failed"
	RefreshSkipped = "skipped"
)

// DataRefreshState is runtime.DataRefreshState (the status reader owns it).
type DataRefreshState = runtime.DataRefreshState

// ReadDataRefresh / DataRefreshFile: see runtime.
var (
	ReadDataRefresh = runtime.ReadDataRefresh
	DataRefreshFile = runtime.DataRefreshFile
)

// DataRefresh runs one refresh; it returns the exit code and the state.
func (e *Engine) DataRefresh(ctx context.Context) (int, DataRefreshState) {
	st := DataRefreshState{At: time.Now().UTC().Format(time.RFC3339), Geo: RefreshSkipped, LGBM: RefreshSkipped}
	md := compiler.DetectMode(e.etcDir())
	if !md.V4() {
		e.Log("[data-refresh] 本路由器尚未由 HomeNet 管理：跳过（由代理插件自身的更新设置负责）")
		st.Reason = "unmanaged"
		return ExitOK, st
	}
	if !e.acquireLock() {
		st.Reason = "busy"
		return e.recordRefresh(ExitErr, st)
	}
	id, tok := e.settleSample(ctx)
	if tok != "" || id.Cfg == "" {
		e.Warn("[data-refresh] 未找到运行中的代理内核：本次不更新，现有数据文件保持不变")
		st.Reason = "core_not_running"
		return e.recordRefresh(ExitErr, st)
	}
	if e.ctlCall(ctx, id.Cfg, "GET", "/version", "") != "200" {
		e.Warn("[data-refresh] 控制器不可达：本次不更新，现有数据文件保持不变")
		st.Reason = "controller_unreachable"
		return e.recordRefresh(ExitErr, st)
	}
	st.Geo = e.refreshStep(ctx, id.Cfg, "/configs/geo", "GeoIP / GeoSite")
	if e.lgbmWanted(ctx, md) {
		st.LGBM = e.refreshStep(ctx, id.Cfg, "/upgrade/lgbm", "LightGBM 模型")
	}
	after, tok2 := e.settleSample(ctx)
	st.PIDSame = tok2 == "" && after.PID == id.PID
	if !st.PIDSame {
		e.Warn("[data-refresh] 更新后代理内核进程变化或不可见（PID " + id.PID + " -> " + after.PID + "）")
	}
	code := ExitOK
	if st.Geo == RefreshFailed || st.LGBM == RefreshFailed || !st.PIDSame {
		code = ExitErr
		if st.Reason == "" {
			st.Reason = "download_failed"
		}
	}
	return e.recordRefresh(code, st)
}

// refreshStep is one controller call (long timeout: the core downloads).
func (e *Engine) refreshStep(ctx context.Context, cfg, path, label string) string {
	c, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	switch st := e.ctlCallT(c, cfg, "POST", path, 140); st {
	case "200", "204":
		e.Log("[data-refresh] " + label + " 已更新（经控制器，核心未重启）")
		return RefreshOK
	default:
		e.Warn("[data-refresh] " + label + " 更新失败（HTTP " + orDash(st) + "）：可能没有可用的出口；现有文件保持不变，不会自动重试")
		return RefreshFailed
	}
}

// lgbmWanted: a Smart core is installed and the intent asks for LightGBM.
func (e *Engine) lgbmWanted(ctx context.Context, md compiler.Mode) bool {
	g, _ := md.Intent.Doc["general"].(map[string]any)
	if on, _ := g["smart_lightgbm"].(bool); !on {
		return false
	}
	if runtime.CoreSmart(ctx, e.runner(), e.Env.CoreBin) != "yes" {
		e.Log("[data-refresh] 已开启 LightGBM，但内核不是 Smart 版本：跳过模型更新")
		return false
	}
	return true
}

func (e *Engine) recordRefresh(code int, st DataRefreshState) (int, DataRefreshState) {
	b, _ := json.Marshal(st)
	dir := filepath.Dir(DataRefreshFile(e.etcDir()))
	if os.MkdirAll(dir, 0o700) == nil {
		_ = platform.WriteFileAtomic(DataRefreshFile(e.etcDir()), append(b, '\n'), 0o600)
	}
	return code, st
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
