package surface

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// cmdExport ports cmd_export (homenet:3161-3184): `export [out]`. The
// verified staging generation's high-risk file wins over HIGH_RISK_FILE;
// staging-verify output and errors are discarded exactly like the bash
// `2>/dev/null` capture. The engine calls run natively (policy), so no
// python3 is required (the bash require_python gate is interpreter glue).
func cmdExport(c *cli, args []string) int {
	env := platform.LoadCLIEnv()
	out := argOr(args, 0, filepath.Join(env.ConfigDir, "OpenClash-v3.1.2-Export.yaml"))
	if st, err := os.Stat(env.SecretsFile); err != nil || !st.Mode().IsRegular() {
		c.err("未找到 " + env.SecretsFile + "，请先执行 ./homenet init")
		return 1
	}
	rules := ""
	if hr := verifiedHighRisk(env); hr != "" && regularFile(hr) {
		rules = hr
	} else if regularFile(env.HighRiskFile) {
		rules = env.HighRiskFile
	}
	r := policy.ExportFull(env.SecretsFile, env.MainTpl, out, rules, c.flags.dryRun)
	engineResult(c, r)
	return r.Code
}

// verifiedHighRisk is `engine staging-verify ... 2>/dev/null` followed by
// json.loads(...).get("high_risk_path", "") ("" on any failure).
func verifiedHighRisk(env platform.CLIEnv) string {
	r := policy.StagingVerify(env.StagingDir, env.SecretsFile, env.TargetCfg, env.LandingFile,
		env.HighRiskFile, filepath.Join(env.RuleDir, "high_risk_custom.yaml"))
	if r.Code != 0 {
		return ""
	}
	var v struct {
		HighRiskPath string `json:"high_risk_path"`
	}
	if json.Unmarshal([]byte(r.OutText), &v) != nil {
		return ""
	}
	return v.HighRiskPath
}

func regularFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// engineResult shows an engine Result like a bash `engine ...` child:
// stdout to stdout, stderr to stderr (both through the I1 wrapper).
func engineResult(c *cli, r policy.Result) {
	if r.OutText != "" {
		c.stdout(r.OutText)
	}
	if r.ErrText != "" {
		c.stderr(r.ErrText)
	}
}
