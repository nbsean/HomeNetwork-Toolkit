package surface

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// `homenet nezha status | pull | import --vps <id> [--node <name>...]`:
// thin wrappers over the rpcd implementation and the same output guard.
// pull runs in the foreground under the task deadline (90 s).

func cmdNezha(c *cli, args []string) int {
	switch {
	case len(args) == 1 && args[0] == "status":
		return cliNezhaEmit(c, "nezha_status", runNezhaStatus(nil))
	case len(args) == 1 && args[0] == "pull":
		return cliNezhaPull(c)
	case len(args) >= 3 && args[0] == "import":
		if p, ok := nezhaImportFlags(args[1:]); ok {
			return cliNezhaEmit(c, "nezha_import", runNezhaImport(p))
		}
	case len(args) >= 3 && args[0] == "export":
		if p, ok := nezhaImportFlags(args[1:]); ok {
			return cliNezhaExport(c, p)
		}
	}
	c.err("用法: homenet nezha status | nezha pull | nezha import|export --vps <id> [--node <name>...] [--source export|discovered]")
	return 1
}

// cliNezhaExport prints the share URI (nezha.NodeURI) of every hysteria2
// node of a cached, re-validated export, or of exactly the named ones (a
// named node without a URI fails). CLI only: no ubus method or field. The
// export passed the private-material scan, so a URI holds client fields.
func cliNezhaExport(c *cli, p map[string]any) int {
	id, names, e := nezhaImportArgs(p)
	if e != nil {
		return cliNezhaEmit(c, "nezha_export", e)
	}
	exp, reject, err := nezha.ReadExport(cfgDir(), id)
	plan, ok := nezha.Plan(exp, names)
	var b strings.Builder
	for _, pl := range plan {
		u, isURI := nezha.NodeURI(pl.Node)
		ok = ok && (isURI || len(names) == 0)
		if isURI {
			b.WriteString(u + "\n")
		}
	}
	if err != nil || reject != "" || !ok || b.Len() == 0 {
		return cliNezhaEmit(c, "nezha_export", map[string]any{"ok": false, "code": codeValidation})
	}
	c.rawOut(b.String())
	return 0
}

func nezhaImportFlags(args []string) (map[string]any, bool) {
	p := map[string]any{}
	var nodes []any
	for i := 0; i+1 < len(args); i += 2 {
		switch v := args[i+1]; args[i] {
		case "--vps":
			if _, dup := p["vps_id"]; dup || v == "" || strconv.Itoa(atoiOr(v)) != v {
				return nil, false
			}
			p["vps_id"] = json.Number(v)
		case "--node":
			nodes = append(nodes, v)
		case "--source": // v2.2.0: export (default) | discovered
			if _, dup := p["source"]; dup {
				return nil, false
			}
			p["source"] = v
		default:
			return nil, false
		}
	}
	if len(args)%2 != 0 || p["vps_id"] == nil {
		return nil, false
	}
	if nodes != nil {
		p["nodes"] = nodes
	}
	return p, true
}

func atoiOr(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func cliNezhaEmit(c *cli, method string, body map[string]any) int {
	rc := 0
	if body["ok"] == false {
		rc = 1
	} else {
		body["ok"] = true
	}
	body["method"] = method
	return cliIntentEmit(c, body, rc)
}

func cliNezhaPull(c *cli) int {
	etc := platform.EtcDir()
	cfg, err := nezha.LoadConfig(etc)
	if err != nil {
		return cliNezhaEmit(c, "nezha_pull", map[string]any{"ok": false, "code": codeValidation, "result_code": nezha.ResultUnknown, "reason": "not_configured"})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out := nezha.Pull(ctx, nezha.PullSpec{Etc: etc, URL: cfg.URL, Token: cfg.Token, Whitelist: cfg.Whitelist, Tools: cfg.Tools,
		Call: platform.CurlJSONRPC, Log: func(s string) { c.warn("nezha: " + s) }})
	return cliNezhaEmit(c, "nezha_pull", map[string]any{"result_code": out.ResultCode, "reason": nullable(out.Reason),
		"warnings": out.Warnings, "vps": out.State.VPS})
}
