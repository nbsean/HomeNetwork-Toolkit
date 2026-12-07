package surface

import (
	"bytes"
	"context"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
)

// `homenet vps deploy [--protocol vless-reality|hysteria2] --vps-id N
// --port P [--sni DOMAIN --dest HOST:PORT] --node-name NAME --region REG
// [--auto-import]` (T-C V2-5; hysteria2 takes no --sni / --dest; B2:
// vless-ws-tls takes --host / --path / --transport instead): the foreground
// form of task_start_vps_deploy under the same 300 s ceiling. The one-time
// deploy PAT is read from stdin only (one line); there is no flag for it.

func cmdVPS(c *cli, args []string) int {
	if len(args) >= 1 && args[0] == "deploy" {
		if req, ok := vpsDeployFlags(args[1:]); ok {
			return cliVPSDeploy(c, req)
		}
	}
	// v2.2.0: homenet vps discover --vps-id N --region REG (deploy PAT on stdin)
	if len(args) == 5 && args[0] == "discover" && args[1] == "--vps-id" && args[3] == "--region" {
		req := nezha.DeployRequest{VPSID: strictAtoi(args[2]), Region: args[4], Mode: nezha.DiscoverMode}
		if req.Validate() == "" {
			return cliVPSDiscover(c, req)
		}
	}
	c.err("用法: homenet vps deploy [--protocol vless-reality|hysteria2|vless-ws-tls] --vps-id <id> --port <端口> [--sni <域名> --dest <主机:端口> | --host <域名> --path </路径> --transport ws|xhttp] --node-name <名> --region <区域> [--auto-import]")
	c.err("      homenet vps discover --vps-id <id> --region <区域>（识别 VPS 上已有节点，只读；部署 PAT 从标准输入读取）")
	return 1
}

func vpsDeployFlags(args []string) (nezha.DeployRequest, bool) {
	r := nezha.DeployRequest{Protocol: nezha.DeployProtocol}
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		k := args[i]
		if seen[k] {
			return r, false
		}
		seen[k] = true
		if k == "--auto-import" {
			r.AutoImport = true
			continue
		}
		if i+1 >= len(args) {
			return r, false
		}
		v := args[i+1]
		i++
		switch k {
		case "--protocol":
			r.Protocol = v
		case "--vps-id":
			r.VPSID = strictAtoi(v)
		case "--port":
			r.Port = strictAtoi(v)
		case "--sni":
			r.SNI = v
		case "--dest":
			r.Dest = v
		case "--node-name":
			r.NodeName = v
		case "--region":
			r.Region = v
		case "--host": // B2: vless-ws-tls
			r.Host = v
		case "--path":
			r.Path = v
		case "--transport":
			r.Transport = v
		default:
			return r, false
		}
	}
	return r, r.Validate() == ""
}

func strictAtoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || strconv.Itoa(n) != s {
		return -1
	}
	return n
}

// readPATStdin reads one line (at most 512 bytes) from stdin.
func readPATStdin() []byte {
	buf, _ := io.ReadAll(io.LimitReader(os.Stdin, 514))
	defer clear(buf)
	line := buf
	if i := bytes.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	line = bytes.TrimSuffix(line, []byte("\r"))
	if !nezha.ValidPAT(line) {
		return nil
	}
	return append([]byte(nil), line...)
}

// cliVPSDiscover (v2.2.0) is the foreground form of task_start_vps_discover.
func cliVPSDiscover(c *cli, req nezha.DeployRequest) int {
	if f := vpsDeployWhitelisted(req.VPSID); f != "" {
		return cliNezhaEmit(c, "vps_discover", map[string]any{"ok": false, "code": codeValidation, "errors": []map[string]string{{"path": f, "code": "enum"}}})
	}
	pat := readPATStdin()
	if pat == nil {
		return cliNezhaEmit(c, "vps_discover", map[string]any{"ok": false, "code": codeValidation, "errors": []map[string]string{{"path": "deploy_pat", "code": "pattern"}}})
	}
	lk, err := lockAction("vps_discover")
	if err != nil {
		clear(pat)
		return cliNezhaEmit(c, "vps_discover", map[string]any{"ok": false, "code": codeBusy})
	}
	defer lk.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	out := runVPSDeploy(ctx, req, pat, func(s string) { c.log("vps discover: " + s) })
	clear(pat)
	body := map[string]any{"result_code": out.ResultCode, "reason": nullable(out.Reason), "stage": out.Stage, "vps_id": req.VPSID, "data": out.Data}
	if out.ResultCode == nezha.DeployFailed {
		body["ok"], body["code"], body["result_code"] = false, codeInternal, "VPS_DISCOVER_FAILED"
	}
	return cliNezhaEmit(c, "vps_discover", body)
}

func cliVPSDeploy(c *cli, req nezha.DeployRequest) int {
	if f := vpsDeployWhitelisted(req.VPSID); f != "" {
		return cliNezhaEmit(c, "vps_deploy", map[string]any{"ok": false, "code": codeValidation, "errors": []map[string]string{{"path": f, "code": "enum"}}})
	}
	if vpsDeployPendingTx() {
		return cliNezhaEmit(c, "vps_deploy", map[string]any{"ok": false, "code": codePendingTx})
	}
	pat := readPATStdin()
	if pat == nil {
		return cliNezhaEmit(c, "vps_deploy", map[string]any{"ok": false, "code": codeValidation, "errors": []map[string]string{{"path": "deploy_pat", "code": "pattern"}}})
	}
	// B1: same per-action lock as the vps_deploy task runner.
	lk, err := lockAction("vps_deploy")
	if err != nil {
		clear(pat)
		return cliNezhaEmit(c, "vps_deploy", map[string]any{"ok": false, "code": codeBusy})
	}
	defer lk.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	out := runVPSDeploy(ctx, req, pat, func(s string) { c.log("vps deploy: " + s) })
	clear(pat)
	body := map[string]any{"result_code": out.ResultCode, "reason": nullable(out.Reason), "stage": out.Stage, "vps_id": req.VPSID}
	if out.ResultCode == nezha.DeployFailed {
		body["ok"] = false
		body["code"] = codeInternal // result_code carries the deploy outcome
	}
	return cliNezhaEmit(c, "vps_deploy", body)
}
