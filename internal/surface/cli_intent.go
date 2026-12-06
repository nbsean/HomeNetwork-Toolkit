package surface

import (
	"encoding/json"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Configuration CLI: `homenet intent show|validate` and `homenet secret
// list`. Output is JSON through the redacting CLI writer; nothing here
// writes. Helpers are plain functions (this file declares no methods on
// types from other files).

func cmdIntent(c *cli, args []string) int {
	sub := argOr(args, 0, "")
	switch sub {
	case "show":
		if len(args) != 1 {
			return cliIntentUsage(c)
		}
		return cliIntentShow(c)
	case "validate":
		return cliIntentValidate(c, args[1:])
	}
	return cliIntentUsage(c)
}

func cmdSecret(c *cli, args []string) int {
	if len(args) != 1 || args[0] != "list" {
		c.err("用法: homenet secret list")
		return 1
	}
	v := readCfgView()
	if v.Code != "" {
		return cliIntentEmit(c, map[string]any{"ok": false, "code": v.Code}, 1)
	}
	return cliIntentEmit(c, map[string]any{"ok": true, "secrets": v.Secrets}, 0)
}

func cliIntentUsage(c *cli) int {
	c.err("用法: homenet intent show | intent validate [--file <路径>]")
	return 1
}

// cliIntentEmit prints one JSON document (guarded like the rpcd output).
func cliIntentEmit(c *cli, body map[string]any, rc int) int {
	addEnvelope(body) // contract 3: CLI JSON carries the same envelope
	out, ok := guardOutput(body)
	if !ok {
		c.err("输出未通过脱敏校验，已拒绝打印")
		return 1
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return 1
	}
	c.stdout(string(b) + "\n")
	return rc
}

func cliIntentShow(c *cli) int {
	v := readCfgView()
	if v.Code != "" {
		return cliIntentEmit(c, map[string]any{"ok": false, "code": v.Code}, 1)
	}
	body := intentBody(v.Loaded)
	body["ok"] = true
	body["secrets_meta"] = v.Secrets
	return cliIntentEmit(c, body, 0)
}

// cliIntentValidate checks the stored intent (or --file) against the
// stored vault without writing anything. Exit 0 valid, 1 otherwise.
func cliIntentValidate(c *cli, args []string) int {
	dir := cfgDir()
	st, code := loadVault(dir)
	if code != "" {
		return cliIntentEmit(c, map[string]any{"ok": false, "code": code}, 1)
	}
	path := intent.Path(dir)
	switch {
	case len(args) == 2 && args[0] == "--file" && args[1] != "":
		path = args[1]
	case len(args) != 0:
		return cliIntentUsage(c)
	}
	b, err := platform.ReadRegularFile(path, intent.MaxFileBytes)
	if err != nil {
		c.err("无法读取意图文件（不存在、不是普通文件或超过大小上限）")
		return 1
	}
	raw, err := intent.DecodeJSON(b)
	if err != nil {
		return cliIntentEmit(c, map[string]any{"ok": false, "code": codeValidation, "valid": false,
			"errors": []vault.FieldError{{Path: "intent", Code: vault.CodeType}}}, 1)
	}
	res := intent.Validate(raw, st)
	if res.SchemaNew {
		return cliIntentEmit(c, map[string]any{"ok": false, "code": codeSchemaUnsupported}, 1)
	}
	valid := len(res.Errors) == 0
	rc := 0
	if !valid {
		rc = 1
	}
	out := map[string]any{"ok": valid, "valid": valid, "errors": capErrors(res.Errors)}
	if !valid {
		out["code"] = codeValidation
	}
	return cliIntentEmit(c, out, rc)
}
