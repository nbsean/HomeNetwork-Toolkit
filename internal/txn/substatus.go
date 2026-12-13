// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"regexp"
	"strconv"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// v2.1.3 manual subscription update (task_start_sub_update): one
// PUT /providers/proxies/sub_<id> on the running core's controller. The core
// fetches the subscription itself (through the provider's own route) and
// swaps the nodes in place: no OpenClash restart, the core PID must not
// change. Nothing HomeNet owns is written, so the configuration lock is not
// taken. One attempt only; on failure the current nodes stay.

// SubUpdateState is the task outcome (counts only, never a name or a URL).
type SubUpdateState struct {
	Added, Removed int                `json:"-"`
	Compared       bool               `json:"-"`
	Sub            string             `json:"sub"`
	Result         string             `json:"result"` // ok / failed
	Reason         string             `json:"reason,omitempty"`
	PIDSame        bool               `json:"pid_same"`
	After          *runtime.SubStatus `json:"after,omitempty"`
}

var reSubID = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)

// ValidSubID: the intent airport id grammar.
func ValidSubID(s string) bool { return reSubID.MatchString(s) }

// SubUpdate refreshes one subscription provider.
func (e *Engine) SubUpdate(ctx context.Context, sub string) (int, SubUpdateState) {
	st := SubUpdateState{Sub: sub, Result: RefreshFailed}
	if !ValidSubID(sub) {
		st.Reason = "invalid_sub"
		return ExitErr, st
	}
	if md := compiler.DetectMode(e.etcDir()); !md.V4() {
		e.Log("[sub-update] 本路由器尚未由 HomeNet 管理：跳过")
		st.Reason = "unmanaged"
		return ExitErr, st
	}
	id, tok := e.settleSample(ctx)
	if tok != "" || id.Cfg == "" {
		e.Warn("[sub-update] 未找到运行中的代理内核：未更新")
		st.Reason = "core_not_running"
		return ExitErr, st
	}
	if e.ctlCall(ctx, id.Cfg, "GET", "/version", "") != "200" {
		e.Warn("[sub-update] 控制器不可达：未更新")
		st.Reason = "controller_unreachable"
		return ExitErr, st
	}
	before, members := e.subFind(ctx, id.Cfg, sub)
	if before == nil {
		e.Warn("[sub-update] 运行中的配置里没有订阅 " + sub + "：未更新（先检查并生效）")
		st.Reason = "unknown_sub"
		return ExitErr, st
	}
	e.Log("[sub-update] 正在经控制器更新订阅 " + sub + "（内核自行下载，不重启）")
	c, cancel := context.WithTimeout(ctx, 100*time.Second)
	code := e.ctlCallT(c, id.Cfg, "PUT", "/providers/proxies/sub_"+sub, 90)
	cancel()
	if code == "200" || code == "204" {
		st.Result = RefreshOK
	} else {
		st.Reason = "download_failed"
		e.Warn("[sub-update] 订阅 " + sub + " 更新失败（HTTP " + orDash(code) + "）：订阅地址可能不可达；现有节点保持不变，不会自动重试")
	}
	var next runtime.SubMembership
	st.After, next = e.subFind(ctx, id.Cfg, sub)
	if st.Result == RefreshOK && st.After != nil {
		e.Log("[sub-update] 订阅 " + sub + " 已更新：节点 " + strconv.Itoa(st.After.Nodes) + " 个")
	}
	after, tok2 := e.settleSample(ctx)
	st.PIDSame = tok2 == "" && after.PID == id.PID && after.Ticks == id.Ticks
	if !st.PIDSame {
		e.Warn("[sub-update] 更新后代理内核进程变化或不可见（PID " + id.PID + " -> " + after.PID + "）")
	}
	if st.Result != RefreshOK || !st.PIDSame {
		if st.Reason == "" {
			st.Reason = "core_changed"
		}
		return ExitErr, st
	}
	st.Added, st.Removed, st.Compared = members.Changes(next)
	return ExitOK, st
}

func (e *Engine) subFind(ctx context.Context, cfg, sub string) (*runtime.SubStatus, runtime.SubMembership) {
	return runtime.SubSnapshot(e.ctlBody(ctx, cfg, "/providers/proxies"), sub)
}
