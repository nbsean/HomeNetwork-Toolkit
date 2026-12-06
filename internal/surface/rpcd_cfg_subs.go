// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// v2.1.3 sub_status (read group): what the running core reports for every
// upstream subscription (GET /providers/proxies on the loopback controller,
// one call, 6 s). Per sub_<id>: node / alive counts, last update time and
// the provider's subscription header numbers (traffic, expiry). Never a
// node name, a server address or a URL; nothing is written. The manual
// update is the diag task task_start_sub_update. This file must not import
// txn or task.

var cfgSubMethods = map[string]cfgMethod{
	"sub_status": {params: map[string]paramSpec{}, run: runSubStatus},
}

func subSignatures() map[string]any {
	return map[string]any{"sub_status": map[string]any{}}
}

// subCtlGet is the controller seam (tests): "<body>\n<status>".
var subCtlGet = func(ctx context.Context, path string) string {
	cfg := platform.LoadPaths().ResolveAuditConfig()
	if cfg == "" {
		return ""
	}
	ep, tok := policy.ResolveEndpoints(cfg)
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
	out, _, _, _ := platform.ExecRunner{}.Run(ctx, "curl", []string{"-q", "-s", "--connect-timeout", "2", "--max-time", "5",
		"--noproxy", "*", "--header", "@-", "--write-out", "\n%{http_code}", "--",
		"http://" + host + ":" + strconv.Itoa(ep.CtrlPort) + path}, []byte(head))
	return strings.TrimRight(string(out), "\n")
}

func runSubStatus(_ map[string]any) map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	out := subCtlGet(ctx, "/providers/proxies")
	body, code := out, ""
	if i := strings.LastIndexByte(out, '\n'); i >= 0 {
		body, code = out[:i], out[i+1:]
	}
	res := map[string]any{"available": false, "subs": []any{}, "at": time.Now().UTC().Format(time.RFC3339)}
	if code != "200" {
		res["reason"] = "controller_unreachable"
		return res
	}
	subs, ok := runtime.ParseSubStatus(body)
	if !ok {
		res["reason"] = "controller_unreachable"
		return res
	}
	list := make([]any, 0, len(subs))
	for _, s := range subs {
		list = append(list, s)
	}
	res["available"], res["subs"] = true, list
	return res
}
