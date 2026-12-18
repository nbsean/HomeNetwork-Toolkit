package nezha

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Shared stage machine against a synthetic panel (node management, discovery,
// renewal, cleanup). The v3.0.0 retired one-click deploy cases were removed.

var deployTok = "nzp_" + "DEPLOYCANARY0005abcdefgh"

// deployPanel answers the deploy calls (deploy PAT) and records them.
type deployPanel struct {
	whoami   map[string]any
	tools    []string
	exec     execResult
	calls    []string
	tokens   []string
	writeBad bool
	wrote    string // fs.write path (B3b)
	longs    []bool
	delay    map[string]time.Duration // per tool, honours ctx
	disc     string                   // v2.2.0: content served by fs.read of DiscoveredPath ("" = tool error)
	reads    []string                 // v2.2.0: fs.read paths
}

func (p *deployPanel) call(ctx context.Context, url string, tok, body []byte, long bool) (platform.RPCReply, error) {
	p.tokens = append(p.tokens, string(tok))
	p.longs = append(p.longs, long)
	var req struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name string         `json:"name"`
			Args map[string]any `json:"arguments"`
		} `json:"params"`
	}
	if url != testURL+"/mcp" || json.Unmarshal(body, &req) != nil {
		return platform.RPCReply{}, fmt.Errorf("bad request")
	}
	if req.Method == "tools/list" {
		p.calls = append(p.calls, "tools/list")
		var ts []any
		for _, t := range p.tools {
			ts = append(ts, map[string]any{"name": t})
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": ts}})
		return platform.RPCReply{HTTPCode: 200, ContentType: "application/json", Body: b}, nil
	}
	p.calls = append(p.calls, req.Params.Name)
	if d := p.delay[req.Params.Name]; d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return platform.RPCReply{}, platform.ErrCurlFailed
		}
	}
	switch req.Params.Name {
	case "meta.whoami":
		return rpcOK(req.ID, p.whoami), nil
	case "fs.write":
		c, _ := req.Params.Args["content"].(string)
		p.wrote, _ = req.Params.Args["path"].(string)
		// S2-A: only the staging names are ever written; the final paths
		// are reached through the stage 3 mv -f alone.
		if long || (p.wrote != RemoteAcme+StageSuffix && p.wrote != RemoteDiscover+StageSuffix && p.wrote != RemoteNodes+StageSuffix) || req.Params.Args["mode"] != "0700" {
			return toolErr(req.ID), nil
		}
		sum := ScriptSHA256([]byte(c))
		if p.writeBad {
			sum = strings.Repeat("0", 64)
		}
		return rpcOK(req.ID, map[string]any{"size": len(c), "sha256": sum}), nil
	case "server.exec":
		args, _ := req.Params.Args["args"].([]any)
		if !long || req.Params.Args["cmd"] != "/bin/sh" || len(args) != 2 || args[0] != "-c" {
			return toolErr(req.ID), nil
		}
		p.calls[len(p.calls)-1] += "|" + args[1].(string)
		return rpcOK(req.ID, p.exec), nil
	case "fs.read": // v2.2.0: the discovery read (deploy PAT, read-side argv)
		path, _ := req.Params.Args["path"].(string)
		p.reads = append(p.reads, path)
		if long || path != DiscoveredPath || p.disc == "" || req.Params.Args["length"] != float64(MaxExportBytes+1) || req.Params.Args["encoding"] != "utf8" {
			return toolErr(req.ID), nil
		}
		sum := ScriptSHA256([]byte(p.disc))
		return rpcOK(req.ID, map[string]any{"content": p.disc, "encoding": "utf8", "size": len(p.disc), "sha256": sum}), nil
	}
	return toolErr(req.ID), nil
}

func goodDeployPanel() *deployPanel {
	return &deployPanel{
		whoami: map[string]any{"scopes": []string{"nezha:server:exec", "nezha:server:write"}, "server_ids": []int{7}},
		tools:  []string{"meta.whoami", "fs.write", "server.exec", "fs.read"},
		exec:   execResult{ExitCode: 0, Out: "homenet-deploy: port 443 listening\n" + nodesDone + "\n"},
	}
}

type deployRun struct {
	out DeployOutcome
	pat []byte
	dp  *deployPanel
	ro  *panel
	log []string
}

func runDeploy(t *testing.T, etc string, req DeployRequest, dp *deployPanel, ro *panel) deployRun {
	t.Helper()
	r := deployRun{pat: []byte(deployTok), dp: dp, ro: ro}
	r.out = Deploy(context.Background(), DeploySpec{
		Req: req, PAT: r.pat, Script: []byte("#!/bin/sh\necho ok\n"), Call: dp.call,
		Pull: PullSpec{Etc: etc, URL: testURL, Token: testTok, Whitelist: []int{7}, Call: ro.call},
		Log:  func(s string) { r.log = append(r.log, s) },
	})
	return r
}

func zeroed(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func touchedVPS(calls []string) bool {
	for _, c := range calls {
		if c == "fs.write" || strings.HasPrefix(c, "server.exec") {
			return true
		}
	}
	return false
}

func mustCmd(t *testing.T, r DeployRequest) string {
	t.Helper()
	c, ok := renderCommand(r)
	if !ok {
		t.Fatal("render")
	}
	return c
}

func runPanelTask(t *testing.T, r DeployRequest, dp *deployPanel) (DeployOutcome, []byte) {
	t.Helper()
	pat := []byte(deployTok)
	out := Deploy(context.Background(), DeploySpec{Req: r, PAT: pat, Script: []byte("#!/bin/sh\necho ok\n"), Call: dp.call,
		Pull: PullSpec{URL: testURL, Whitelist: []int{7}}})
	return out, pat
}

func TestRetiredParametersAreRefused(t *testing.T) {
	for _, req := range []DeployRequest{ds("US"), rn("", false), NodesRequest(7, "list", nil)} {
		for _, key := range []string{"protocol", "port", "auto_import", "sni", "dest", "node_name", "path", "transport"} {
			p := req.Params()
			p[key] = "obsolete"
			if _, ok := ParseDeployParams(p); ok {
				t.Errorf("%s accepted obsolete key %s", req.Mode, key)
			}
		}
	}
}
