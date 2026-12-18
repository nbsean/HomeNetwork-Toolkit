// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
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

var cfgSubMethods = []cfgMethod{
	{name: "service_rules", run: runServiceRules, params: []paramSpec{{"plan", kindObject, false}}},
	{name: "sub_status", run: runSubStatus},
}

// subCtlGet is the controller seam (tests): "<body>\n<status>".
var subCtlGet = func(ctx context.Context, path string) string {
	paths := platform.LoadPaths()
	cfg := paths.ResolveAuditConfig()
	if path == "/proxies" || path == "/connections" {
		paths.LoadedConfig = paths.OpenClashDir + "/HomeNet-v4.yaml"
		if rt := paths.ResolveAuditConfig(); rt != "" {
			cfg = rt
		}
	}
	if cfg == "" {
		return ""
	}
	ep, ok := controllerEndpoints(cfg)
	if !ok {
		return ""
	}
	return strings.TrimRight(string(controllerRequest(ctx, &ep, path, false, false)), "\n")
}

// The caller chooses the configuration source. Both paths require the
// same validated controller address and port before invoking curl.
func controllerEndpoints(cfg string) (policy.Endpoints, bool) {
	ep, tok := policy.ResolveEndpoints(cfg)
	return ep, tok == "" && ep.CtrlConnectHost != "" && ep.CtrlPort >= 1
}

// Only the fixed connections/rules pair shares a curl process and one local
// connection. Keep credentials on stdin and request status per response.
func controllerRequest(ctx context.Context, ep *policy.Endpoints, path string, pair, unpin bool) []byte {
	head := "\n"
	if ep.Secret != "" {
		head = "Authorization: Bearer " + ep.Secret + "\n"
	}
	host := ep.CtrlConnectHost
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	args := []string{"-q", "-s", "--connect-timeout", "2", "--max-time", "5",
		"--noproxy", "*", "--header", "@-", "--write-out", "\n%{http_code}"}
	serviceSample := path == "service-sample"
	var limit string
	switch path {
	case "front-burst":
		path, limit = "/connections", "32768"
	case "front-burst-end", "service-sample":
		path, limit = "/connections", "16384"
	case "front-streams":
		path, limit = "/connections", "262144"
	case "/proxies", "/connections":
		limit = "2097152"
	case "/rules":
		limit = "1048576"
	}
	if limit != "" {
		args = append(args, "--max-filesize", limit)
	}
	if unpin || strings.HasPrefix(path, "/connections/") {
		args = append(args, "--request", "DELETE", "--max-filesize", "1024")
	}
	base := "http://" + host + ":" + strconv.Itoa(ep.CtrlPort)
	if strings.HasPrefix(path, "/dns/query?") {
		// The public domain and bearer token stay off the process command line.
		if strings.ContainsAny(ep.Secret+base+path, "\r\n") {
			return nil
		}
		args = []string{"-q", "-s", "--connect-timeout", "2", "--max-time", "4", "--noproxy", "*", "--max-filesize", "65536", "--write-out", "\n%{http_code}", "--config", "-"}
		head = "url = " + strconv.Quote(base+path) + "\n"
		if ep.Secret != "" {
			head += "header = " + strconv.Quote("Authorization: Bearer "+ep.Secret) + "\n"
		}
	} else if strings.HasPrefix(path, "/proxies/") {
		parts := strings.Split(path, "\x1e")
		if len(parts) > 3 {
			return nil
		}
		args = append(args, "--max-filesize", "65536")
		if len(parts) > 1 {
			args = append(args, "--write-out", "\n%{http_code}\x1e")
		}
		args = append(args, "--")
		for _, part := range parts {
			if !strings.HasPrefix(part, "/proxies/") {
				return nil
			}
			args = append(args, base+part)
		}
	} else if pair {
		args = append(args, "--write-out", "\n%{http_code}\x1e", "--", base+"/connections", base+"/rules")
	} else {
		args = append(args, "--", base+path)
	}
	out, _, rc, e := platform.ExecRunner{}.Run(ctx, "curl", args, []byte(head))
	if serviceSample && rc == 63 { // curl file size exceeded, never retain a partial body
		return []byte{}
	}
	if e != nil || rc != 0 {
		return nil
	}
	return out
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
	body, ok := strings.CutSuffix(subCtlGet(ctx, "/providers/rules"), "\n200")
	var data struct {
		Providers map[string]struct {
			UpdatedAt string `json:"updatedAt"`
		} `json:"providers"`
	}
	times := map[string]string{}
	ok = ok && json.Unmarshal([]byte(body), &data) == nil && data.Providers != nil
	if ok {
		for name, provider := range data.Providers {
			service, domain := strings.CutSuffix(name, "_domain")
			if compiler.PublicProvider(name) || name == "telegram_ip" || (domain && intent.KnownService(service)) {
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
	body, ok := strings.CutSuffix(subCtlGet(ctx, "/providers/proxies"), "\n200")
	res := map[string]any{"available": false, "subs": []any{}, "at": time.Now().UTC().Format(time.RFC3339)}
	if !ok {
		res["reason"] = "controller_unreachable"
		return res
	}
	subs, incomplete, ok := runtime.RegionalStatus(body)
	if len(incomplete) != 0 {
		res["incomplete"] = incomplete
	}
	if !ok {
		res["reason"] = "invalid_provider"
		return res
	}
	list := make([]any, 0, len(subs))
	for _, s := range subs {
		list = append(list, s)
	}
	res["available"], res["subs"] = true, list
	return res
}
