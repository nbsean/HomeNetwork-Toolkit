package surface

import (
	"encoding/json"
	"strconv"
)

// `homenet inbound export <listener_id> [--host <h>] [--port <p>] --format
// uri|clash-node|clash-portable|json` and `homenet inbound rotate --ref
// <ref> --protocol <proto> [--ss-cipher <cipher>]`. Both reuse the rpcd
// implementation and its output guard (guardMethod with the same exempt
// path); this file declares no methods on types from other files.

func cmdInbound(c *cli, args []string) int {
	sub := argOr(args, 0, "")
	opts, pos, ok := inboundFlags(args)
	switch {
	case !ok:
	case sub == "export" && len(pos) == 2:
		return cliInboundExport(c, pos[1], opts)
	case sub == "rotate" && len(pos) == 1:
		return cliInboundRotate(c, opts)
	}
	c.err("用法: homenet inbound export <listener_id> [--host <h>] [--port <p>] --format uri|clash-node|clash-portable|json | inbound rotate --ref <ref> --protocol <proto> [--ss-cipher <cipher>]")
	return 1
}

var inboundFlagNames = map[string]bool{"--host": true, "--port": true, "--format": true, "--ref": true, "--protocol": true, "--ss-cipher": true}

func inboundFlags(args []string) (map[string]string, []string, bool) {
	opts := map[string]string{}
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !inboundFlagNames[a] {
			pos = append(pos, a)
			continue
		}
		if i+1 >= len(args) || args[i+1] == "" || opts[a] != "" {
			return nil, nil, false
		}
		opts[a] = args[i+1]
		i++
	}
	return opts, pos, true
}

// cliGuardEmit prints one guarded document; the exempt path is the same
// as the rpcd method's.
func cliGuardEmit(c *cli, method string, body map[string]any, rc int) int {
	addEnvelope(body) // contract 3: CLI JSON carries the same envelope
	out, ok := guardMethod(method, body)
	if !ok {
		c.err("输出未通过脱敏校验，已拒绝打印")
		return 1
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return 1
	}
	c.rawOut(string(b) + "\n")
	return rc
}

func cliInboundRotate(c *cli, o map[string]string) int {
	if o["--ref"] == "" || o["--protocol"] == "" || o["--host"] != "" || o["--port"] != "" || o["--format"] != "" {
		c.err("用法: homenet inbound rotate --ref <ref> --protocol <proto> [--ss-cipher <cipher>]")
		return 1
	}
	p := map[string]any{"ref": o["--ref"], "protocol": o["--protocol"]}
	if s := o["--ss-cipher"]; s != "" {
		p["ss_cipher"] = s
	}
	body := runInboundRotate(p)
	rc := 0
	if body["ok"] == false {
		rc = 1
	} else {
		body["ok"] = true
	}
	return cliGuardEmit(c, "inbound_rotate", body, rc)
}

var exportViews = map[string]string{"uri": "uri", "clash-node": "clash_node_yaml", "clash-portable": "clash_portable_yaml", "json": "client_json"}

func cliInboundExport(c *cli, id string, o map[string]string) int {
	view, ok := exportViews[o["--format"]]
	port := 0
	if s := o["--port"]; s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != s {
			ok = false
		}
		port = n
	}
	if !ok || o["--ref"] != "" || o["--protocol"] != "" || o["--ss-cipher"] != "" {
		c.err("用法: homenet inbound export <listener_id> [--host <h>] [--port <p>] --format uri|clash-node|clash-portable|json")
		return 1
	}
	b, secrets, code := exportBundle(id, o["--host"], port)
	if code != "" {
		return cliIntentEmit(c, map[string]any{"ok": false, "code": code}, 1)
	}
	views := map[string]any{"uri": b.URI + "\n", "clash_node_yaml": b.Node, "clash_portable_yaml": b.Portable, "client_json": b.Client}
	out, ok := guardMethod("inbound_export", map[string]any{"export_bundle": views, exemptSecretsKey: secrets})
	if !ok {
		c.err("输出未通过脱敏校验，已拒绝打印")
		return 1
	}
	v := out["export_bundle"].(map[string]any)[view]
	if s, isText := v.(string); isText {
		c.rawOut(s)
		return 0
	}
	j, _ := json.MarshalIndent(v, "", "  ")
	c.rawOut(string(j) + "\n")
	return 0
}
