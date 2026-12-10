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

// `homenet vps discover --vps-id N --region REG` (v2.2.0): the foreground
// form of task_start_vps_discover, read-only, under the same 300 s ceiling.
// The one-time deploy PAT is read from stdin only (one line); there is no
// flag for it. The deploy subcommand was retired with the legacy one-click
// deployment (v3.0.0): node creation lives in the console and node-manager.sh.

func cmdVPS(c *cli, args []string) int {
	// v2.2.0: homenet vps discover --vps-id N --region REG (deploy PAT on stdin)
	if len(args) == 5 && args[0] == "discover" && args[1] == "--vps-id" && args[3] == "--region" {
		req := nezha.DeployRequest{VPSID: strictAtoi(args[2]), Region: args[4], Mode: nezha.DiscoverMode}
		if req.Validate() == "" {
			return cliVPSDiscover(c, req)
		}
	}
	c.err("用法: homenet vps discover --vps-id <id> --region <区域>（识别 VPS 上已有节点，只读；部署 PAT 从标准输入读取）")
	return 1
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
