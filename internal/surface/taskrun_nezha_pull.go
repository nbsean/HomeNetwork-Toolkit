package surface

import (
	"context"
	"fmt"
	"io"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/task"
)

// task_start_nezha_pull runner (__task-run process). This file must not
// import txn: the pull only calls the four read-only MCP tools and writes
// $HOMENET_ETC/cache/nezha. Every outcome is a completed task (exit 0);
// the result code is NEZHA_OK / NEZHA_PARTIAL / NEZHA_UNKNOWN, and an
// unreachable panel, a refused token or an unreadable reply is "unknown",
// never a failure or an offline server. Warnings (e.g. an over-privileged
// token) are structured in state.json (nezha_status) and listed as closed
// tokens in the task reason.

// nezhaCaller is the production transport.
var nezhaCaller nezha.Caller = platform.CurlJSONRPC

func nezhaPullAction(ctx context.Context, log io.Writer) task.Result {
	etc := platform.EtcDir()
	cfg, err := nezha.LoadConfig(etc)
	if err != nil {
		fmt.Fprintln(log, "[homenet][WARN] nezha: not configured (intent nezha section or its credentials missing)")
		return task.Result{ExitCode: 0, ResultCode: nezha.ResultUnknown, Reason: "not_configured"}
	}
	out := nezha.Pull(ctx, nezha.PullSpec{
		Etc: etc, URL: cfg.URL, Token: cfg.Token, Whitelist: cfg.Whitelist, Tools: cfg.Tools,
		Call: nezhaCaller, Log: func(s string) { fmt.Fprintln(log, "[homenet][WARN] nezha: "+s) },
	})
	cfg.Token = ""
	for _, w := range out.Warnings {
		fmt.Fprintf(log, "[homenet][WARN] nezha: %s vps=%d (read-only pull continued)\n", w.Code, w.VPSID)
	}
	for _, v := range out.State.VPS {
		fmt.Fprintf(log, "[homenet] nezha: vps %d %s %s\n", v.VPSID, v.Status, v.Reason)
	}
	reason := out.Reason
	if w := nezha.WarningTokens(out.Warnings); w != "" {
		reason = joinReason(reason, "warnings="+w)
	}
	return task.Result{ExitCode: 0, ResultCode: out.ResultCode, Reason: reason}
}

func joinReason(a, b string) string {
	if a == "" {
		return b
	}
	return a + ";" + b
}
