// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// v2.1.3 manual subscription update (task_start_sub_update): one
// PUT /providers/proxies/sub_<id> on the running core's controller. The core
// fetches the subscription itself (through the provider's own route) and
// swaps the nodes in place: no OpenClash restart, the core PID must not
// change. Nothing HomeNet owns is written, so the configuration lock is not
// taken. One attempt only. On failure, compare the node lists.

// Only counts and fixed diagnostic codes leave the controller boundary.
type SubUpdateState struct {
	Diagnostic     string             `json:"-"`
	Retained       bool               `json:"-"`
	Added, Removed int                `json:"-"`
	Compared       bool               `json:"-"`
	Sub            string             `json:"sub"`
	Result         string             `json:"result"` // ok / failed
	Reason         string             `json:"reason,omitempty"`
	PIDSame        bool               `json:"pid_same"`
	After          *runtime.SubStatus `json:"after,omitempty"`
}

// ValidSubID: the intent airport id grammar.
func ValidSubID(s string) bool { return intent.ValidID(s) }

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
	if !members.Present() {
		e.Warn("[sub-update] 运行中的配置里没有订阅 " + sub + "：未更新（先检查并生效）")
		st.Reason = "unknown_sub"
		return ExitErr, st
	}
	e.Log("[sub-update] 正在经控制器更新订阅 " + sub + "（内核自行下载，不重启）")
	c, cancel := context.WithTimeout(ctx, 100*time.Second)
	raw, timeout := e.ctlResponse(c, id.Cfg, "PUT", "/providers/proxies/sub_"+sub, "", 90)
	code := statusOf(raw)
	cancel()
	var next runtime.SubMembership
	st.After, next = e.subFind(ctx, id.Cfg, sub)
	added, removed, compared := members.Changes(next)
	if timeout || code != "200" && code != "204" {
		st.Reason = "download_failed"
		st.Diagnostic = subDiagnostic(raw, code, timeout)
		e.Warn("[sub-update] 订阅更新失败，未自动重试")
	} else if st.After == nil {
		st.Reason, st.Diagnostic = "readback_failed", "unverified"
		e.Warn("[sub-update] 已请求更新，未能核对当前节点")
	} else if st.After.Nodes == 0 {
		st.Reason, st.Diagnostic = "download_failed", "empty"
		e.Warn("[sub-update] 更新后未发现节点")
	}
	after, tok2 := e.settleSample(ctx)
	st.PIDSame = tok2 == "" && after.PID == id.PID && after.Ticks == id.Ticks
	if !st.PIDSame {
		e.Warn("[sub-update] 更新后代理内核进程变化或不可见（PID " + id.PID + " -> " + after.PID + "）")
		st.Reason = "core_changed"
		st.After = nil
	}
	if st.Reason != "" {
		st.Retained = st.PIDSame && before != nil && compared && before.Nodes > 0 && added == 0 && removed == 0
		return ExitErr, st
	}
	st.Result = RefreshOK
	e.Log("[sub-update] 订阅已更新")
	st.Added, st.Removed, st.Compared = added, removed, compared
	return ExitOK, st
}

func (e *Engine) subFind(ctx context.Context, cfg, sub string) (*runtime.SubStatus, runtime.SubMembership) {
	return runtime.SubSnapshot(e.ctlBody(ctx, cfg, "/providers/proxies"), sub)
}

// The outer HTTP code belongs to the controller. Only explicit upstream
// evidence in a bounded error message can identify a subscription response.
// Neither the message nor the link is copied into the task or logs.
func subDiagnostic(raw, code string, timeout bool) string {
	if timeout || code == "408" || code == "504" {
		return "timeout"
	}
	var body struct{ Message string }
	if msg, ok := strings.CutSuffix(raw, "\n"+code); ok && len(msg) <= 4096 && json.Unmarshal([]byte(msg), &body) == nil {
		// Ignore URL fields, including misleading path or query tokens.
		fields := strings.Fields(strings.ToLower(body.Message))
		for i, field := range fields {
			if strings.Contains(field, "://") {
				fields[i] = ""
			}
		}
		s := strings.Join(fields, " ")
		for _, k := range []string{"403", "404"} {
			for _, prefix := range []string{"status code ", "status code: ", "status: ", "http ", "http/1.1 ", "http/2 ", "status code is "} {
				if _, tail, found := strings.Cut(s, prefix+k); found && (tail == "" || tail[0] < '0' || tail[0] > '9') {
					return k
				}
			}
		}
		switch {
		case strings.Contains(s, "timeout"), strings.Contains(s, "timed out"), strings.Contains(s, "deadline exceeded"):
			return "timeout"
		case strings.Contains(s, "no proxies"), strings.Contains(s, "no valid proxy"), strings.Contains(s, "empty proxy"), strings.Contains(s, "empty proxies"), strings.Contains(s, "doesn't have any proxy"):
			return "empty"
		case strings.Contains(s, "unmarshal"), strings.Contains(s, "yaml:"), strings.Contains(s, "invalid format"), strings.Contains(s, "invalid base64"):
			return "format"
		}
	}
	switch code {
	case "403", "404":
		return "controller_" + code
	case "", "000":
		return "controller"
	}
	return "unknown"
}
