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

// cliUsageV4 is printed by `homenet help v4`. It is a separate section:
// cliUsage stays the frozen bash usage text, byte for byte.
const cliUsageV4 = `v4 子命令（help v4）:
  intent show | validate | import [--dry-run]       v4 意图文件查看、校验与 v3 导入
  secret ...                                        v4 凭据库（只显示脱敏元数据）
  inbound rotate | export ...                       入站回连密钥轮换与导出
  nezha status | pull | import --vps <id> [--node <名>...]
                                                    Nezha 只读拉取节点导出并手动导入（不 sync/apply）
  nezha export --vps <id> [--node <名>...]          打印已缓存导出中 Hysteria2 节点的分享链接（pinSHA256）
  vps deploy [--protocol vless-reality|hysteria2|vless-ws-tls] --vps-id <id> --port <端口> [--sni <域名> --dest <主机:端口> | --host <域名> --path </路径> --transport ws|xhttp] --node-name <名> --region <区域> [--auto-import]
                                                    经 Nezha 一键部署 VLESS-Reality / Hysteria2 / VLESS-WS-TLS（CDN）节点；一次性部署 PAT 只从标准输入读取
`

func cmdVPS(c *cli, args []string) int {
	if len(args) >= 1 && args[0] == "deploy" {
		if req, ok := vpsDeployFlags(args[1:]); ok {
			return cliVPSDeploy(c, req)
		}
	}
	c.err("用法: homenet vps deploy [--protocol vless-reality|hysteria2|vless-ws-tls] --vps-id <id> --port <端口> [--sni <域名> --dest <主机:端口> | --host <域名> --path </路径> --transport ws|xhttp] --node-name <名> --region <区域> [--auto-import]（部署 PAT 从标准输入读取）")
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
		body["code"] = out.ResultCode
	}
	return cliNezhaEmit(c, "vps_deploy", body)
}
