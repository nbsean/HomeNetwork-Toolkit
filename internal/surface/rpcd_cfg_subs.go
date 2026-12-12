// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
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
	"service_rules": {params: map[string]paramSpec{"plan": {kindObject, false}}, run: runServiceRules},
	"sub_status":    {params: map[string]paramSpec{}, run: runSubStatus},
}

func subSignatures() map[string]any {
	return map[string]any{"service_rules": map[string]any{"plan": map[string]any{}}, "sub_status": map[string]any{}}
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

// Only publish update times of built-in service providers.
func runServiceRules(p map[string]any) map[string]any {
	if plan, ok := p["plan"].(map[string]any); ok {
		if plan["inspect"] == true {
			return inspectPlan(plan)
		}
		result, valid := intent.PlanServices(plan)
		if !valid {
			return cfgErr(codeInvalidParam)
		}
		return result
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	response := subCtlGet(ctx, "/providers/rules")
	i := strings.LastIndexByte(response, '\n')
	var data struct {
		Providers map[string]struct {
			UpdatedAt string `json:"updatedAt"`
		} `json:"providers"`
	}
	times := map[string]string{}
	ok := i >= 0 && response[i+1:] == "200" && json.Unmarshal([]byte(response[:i]), &data) == nil && data.Providers != nil
	if ok {
		for name, provider := range data.Providers {
			service, domain := strings.CutSuffix(name, "_domain")
			if name == "telegram_ip" || (domain && intent.KnownService(service)) {
				times[name] = ""
				if t, err := time.Parse(time.RFC3339Nano, provider.UpdatedAt); err == nil && !t.IsZero() {
					times[name] = t.UTC().Format(time.RFC3339)
				}
			}
		}
	}
	return map[string]any{"available": ok, "providers": times, "covered": intent.CoveredServices(times)}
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
