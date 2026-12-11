//go:build linux

package surface

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/nezha"
)

// T-C V2-5: the shared rpcd VPS task entry (`task_start_*`) through the real
// `__rpcd call` path, the detached `__task-run <id> --pat-fd=4` runner and a
// fake curl on PATH.
// The deploy PAT canary is assembled at run time; it must have zero hits
// in every file, argv, environment and reply (V25 negative #1).

var (
	vdCanaryBody = "DEPLOYCANARY" + "0007abcdefghij"
	vdCanaryPAT  = "nzp_" + vdCanaryBody
)

func vdParams(extra map[string]any) map[string]any {
	m := map[string]any{"vps_id": 7, "protocol": "vless-reality", "port": 443, "sni": "www.example.com",
		"dest": "www.example.com:443", "node_name": "jp1", "region": "JP", "deploy_pat": vdCanaryPAT}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
			continue
		}
		m[k] = v
	}
	return m
}

func repoScript(t *testing.T) []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(nezha.NodesScriptRel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// vdPanel installs a curl stub for both tokens. It classifies each call
// (D = deploy token, R = read-only token) without writing any token, and
// at the first deploy call records the runner's fd 3 / fd 4 targets,
// cmdline and environment (the runner is the stub's parent).
func vdPanel(t *testing.T, b *cfgBox, whoami map[string]any, exec map[string]any) string {
	dir := filepath.Join(b.root, "panel")
	os.MkdirAll(dir, 0o700)
	script := repoScript(t)
	sum := sha256.Sum256(script)
	exp := nzExport(t, 7, nzNode("jp1"))
	esum := sha256.Sum256(exp)
	roWho := map[string]any{"user_id": 1, "is_admin": false, "token_id": 1, "scopes": []string{"nezha:server:read", "nezha:inventory:read"}, "server_ids": []int{7}}
	replies := map[string]string{
		"D-meta.whoami": mcpReply(whoami),
		"R-meta.whoami": mcpReply(roWho),
		"D-tools.list":  `{"jsonrpc":"2.0","id":__ID__,"result":{"tools":[{"name":"meta.whoami"},{"name":"fs.write"},{"name":"server.exec"},{"name":"fs.read"}]}}`,
		"D-fs.write":    mcpReply(map[string]any{"size": len(script), "sha256": hex.EncodeToString(sum[:])}),
		"D-server.exec": mcpReply(exec),
		"R-server.list": mcpReply(map[string]any{"servers": []any{map[string]any{"id": 7, "name": "a", "online": true}}, "count": 1}),
		"R-fs.read":     mcpReply(map[string]any{"content": string(exp), "encoding": "utf8", "size": len(exp), "sha256": hex.EncodeToString(esum[:])}),
	}
	for k, v := range replies {
		os.WriteFile(filepath.Join(dir, "reply-"+k), []byte(v), 0o600)
	}
	stub := "#!/bin/sh\nD='" + dir + "'\n" +
		"printf '%s\\n' \"$@\" >> \"$D/argv\"\nenv >> \"$D/env\"\ncfg=$(cat)\n" +
		"case \"$cfg\" in *" + "DEPLOYCANARY" + "*) who=D ;; *) who=R ;; esac\n" +
		"tool=$(printf '%s' \"$cfg\" | sed -n 's/.*\\\\\"name\\\\\":\\\\\"\\([a-z.]*\\)\\\\\".*/\\1/p' | head -n1)\n" +
		"case \"$cfg\" in *'\\\"method\\\":\\\"tools/list\\\"'*) tool=tools.list ;; esac\n" +
		"id=$(printf '%s' \"$cfg\" | sed -n 's/.*\\\\\"id\\\\\":\\([0-9]*\\).*/\\1/p' | head -n1)\n" +
		"echo \"$who-$tool\" >> \"$D/calls\"\n" +
		"if [ \"$who\" = D ] && [ ! -f \"$D/fd3\" ]; then\n" +
		"  readlink /proc/$PPID/fd/3 > \"$D/fd3\"; for f in /proc/$PPID/fd/*; do readlink \"$f\"; done > \"$D/runnerfds\"\n" +
		"  tr '\\0' ' ' < /proc/$PPID/cmdline > \"$D/cmdline\"; tr '\\0' '\\n' < /proc/$PPID/environ > \"$D/environ\"\n" +
		"  ls /proc/$$/fd > \"$D/selffd\"\nfi\n" +
		"[ -f \"$D/reply-$who-$tool\" ] || exit 7\n" +
		"sed \"s/__ID__/$id/\" \"$D/reply-$who-$tool\"\nprintf '\\n200\\napplication/json'\n"
	os.WriteFile(filepath.Join(dir, "curl"), []byte(stub), 0o755)
	share, _ := filepath.Abs(filepath.Join("..", ".."))
	b.env = append(b.env, "PATH="+dir+":"+os.Getenv("PATH"), "HOMENET_SHARE_DIR="+share)
	return dir
}

func goodDeployWhoami() map[string]any {
	return map[string]any{"user_id": 1, "is_admin": false, "token_id": 9, "scopes": []string{"nezha:server:exec", "nezha:server:write"}, "server_ids": []int{7}}
}

func goodExec() map[string]any {
	return map[string]any{"exit_code": 0, "stdout": "homenet-deploy: export written\nhomenet-deploy: done\n", "stderr": "", "duration_ms": 10}
}

func noPAT(t *testing.T, where, s string) {
	t.Helper()
	if strings.Contains(s, vdCanaryBody) {
		t.Fatalf("deploy PAT canary found in %s", where)
	}
}

func readOr(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}
