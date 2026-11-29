package surface

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v4 configuration CLI: `homenet intent show|validate|import-v3` and
// `homenet secret list`. Output is JSON through the redacting CLI writer;
// show / validate / list never write. import-v3 holds .cfg.lock and writes
// secrets.yaml before intent.json. Helpers here are plain functions (this
// file declares no methods on types from other files).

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
	case "import-v3":
		if len(args) != 1 {
			return cliIntentUsage(c)
		}
		return cliIntentImport(c, c.flags.dryRun)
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
	c.err("用法: homenet intent show | intent validate [--file <路径>] | intent import-v3 [--dry-run]")
	return 1
}

// cliIntentEmit prints one JSON document (guarded like the rpcd output).
func cliIntentEmit(c *cli, body map[string]any, rc int) int {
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
		return cliIntentEmit(c, map[string]any{"ok": false, "valid": false,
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
	return cliIntentEmit(c, map[string]any{"ok": valid, "valid": valid, "errors": capErrors(res.Errors)}, rc)
}

// cliIntentV3Input reads the existing v3 secrets file with the strict v3
// parser and keeps only what import-v3 moves.
func cliIntentV3Input() (intent.V3Input, error) {
	env := platform.LoadCLIEnv()
	s, err := policy.ParseSecretsYAML(env.SecretsFile)
	if err != nil {
		return intent.V3Input{}, errors.New("v3 secrets 无法解析")
	}
	in := intent.V3Input{Primary: s.SubPrimary, PersonalDomains: s.PersonalDomains, Present: map[string]bool{
		"gist.token": s.GistToken != "", "gist.raw_url": s.GistRawURL != "", "gist.rules": len(s.GistRules) > 0,
		"gist_landing_url": s.GistLandingURL != "", "high_risk_domains": len(s.HighRiskDomains) > 0,
		"controller_secret": s.ControllerSecret != "", "controller_bind": s.ControllerBind != "", "proxy_bind": s.ProxyBind != "",
	}}
	for _, b := range s.SubBackups {
		in.Backups = append(in.Backups, intent.V3Backup{Name: b["name"], URL: b["url"]})
	}
	for _, n := range s.VPSNodes {
		m := map[string]string{}
		for k, v := range n {
			m[k] = fmt.Sprint(v)
		}
		in.Nodes = append(in.Nodes, m)
	}
	return in, nil
}

func cliIntentImport(c *cli, dryRun bool) int {
	in, err := cliIntentV3Input()
	if err != nil {
		c.err("无法读取现有 v3 配置（文件缺失或格式不符），未写入任何文件")
		return 1
	}
	im := intent.ImportV3(in)
	report := cliIntentReport(in, im, dryRun)
	if len(im.Errors) > 0 || dryRun {
		rc := 0
		if len(im.Errors) > 0 {
			rc = 1
		}
		report["ok"] = rc == 0
		return cliIntentEmit(c, report, rc)
	}
	res := withCfgLock(func(dir string) map[string]any { return cliIntentCommit(dir, im) })
	for k, v := range res {
		report[k] = v
	}
	if _, failed := res["code"]; failed {
		report["ok"] = false
		return cliIntentEmit(c, report, 1)
	}
	report["ok"] = true
	return cliIntentEmit(c, report, 0)
}

// cliIntentCommit refuses to overwrite an existing v4 configuration, then
// writes secrets.yaml first and intent.json second.
func cliIntentCommit(dir string, im intent.Import) map[string]any {
	for _, p := range []string{vault.Path(dir), intent.Path(dir)} {
		if ok, err := platform.RegularFileExists(p); ok || err != nil {
			return map[string]any{"code": codeConflict}
		}
	}
	st := vault.New()
	now := nowStamp()
	for _, nc := range im.Creds {
		if err := st.Put(nc.Ref, nc.Cred, now); err != nil {
			return map[string]any{"code": codeInternal}
		}
	}
	res := intent.Validate(im.Doc, st)
	if len(res.Errors) > 0 {
		return map[string]any{"code": codeValidation, "errors": capErrors(res.Errors)}
	}
	if err := vault.Save(dir, st); err != nil {
		return map[string]any{"code": codeInternal}
	}
	if err := intent.Save(dir, res.Doc, 1); err != nil {
		_ = os.Remove(vault.Path(dir))
		return map[string]any{"code": codeInternal}
	}
	return map[string]any{"revision": 1}
}

// cliIntentReport lists the plan (reference names and types only) and the
// v3 fields that stay in v3.
func cliIntentReport(in intent.V3Input, im intent.Import, dryRun bool) map[string]any {
	creds := []any{}
	for _, nc := range im.Creds {
		creds = append(creds, map[string]any{"ref": nc.Ref, "type": nc.Cred.Type})
	}
	retained := []string{}
	for _, k := range intent.RetainedV3 {
		if in.Present[k] {
			retained = append(retained, k)
		}
	}
	sort.Strings(retained)
	airports, _ := im.Doc["airports"].([]any)
	nodes, _ := im.Doc["self_nodes"].([]any)
	return map[string]any{
		"dry_run": dryRun,
		"plan": map[string]any{"airports": len(airports), "self_nodes": len(nodes),
			"personal_ref": im.Doc["personal_ref"] != nil, "credentials": creds},
		"retained_in_v3": retained,
		"errors":         capErrors(im.Errors),
	}
}
