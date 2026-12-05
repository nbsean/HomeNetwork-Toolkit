package surface

import (
	"context"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// Native CLI commands backed by txn/runtime (homenet:3242-3257). Exit codes
// follow §2.1.2: 0 / 1 / 2 / 3 / 130 / 143; the internal probe sub-phase
// codes 11/12 never leave txn (ruling C.1).

func cmdSync(c *cli, _ []string) int {
	e := c.newEngine()
	defer e.Close()
	code := e.Sync(context.Background())
	if !c.flags.dryRun {
		envRefresh(c, false)
	}
	cliWarnCodes(c, e.WarnCodes)
	return code
}

func cmdApply(c *cli, args []string) int {
	e := c.newEngine()
	defer e.Close()
	if n := len(args); n > 0 && args[n-1] == "--window" { // v1.6.0 PR H: maintenance window confirmed
		e.WindowConfirmed, args = true, args[:n-1]
	}
	if gen, ok := applyGenerationArg(args); !ok {
		c.err("用法: homenet apply [--generation <id>] [--window]")
		return 1
	} else {
		e.GenerationID = gen
	}
	code := e.Apply(context.Background())
	cliWarnCodes(c, e.WarnCodes)
	return code
}

// cliWarnCodes (B1 carry-over e) prints the v4 generation's warn finding
// codes on one line, codes only (the same list as task_status
// warn_codes). Nothing is printed when there are none, or on the v3 path
// (nil), so v3 output stays byte-identical.
func cliWarnCodes(c *cli, codes []string) {
	if len(codes) > 0 {
		c.log("warn_codes: " + strings.Join(codes, ","))
	}
}

// cmdRollback is `rollback [backup_file]` (homenet:3245).
func cmdRollback(c *cli, args []string) int {
	e := c.newEngine()
	defer e.Close()
	return e.Rollback(context.Background(), argOr(args, 0, ""))
}

// cmdProbe is `probe [cfg]` = probe_connectivity "${POS_ARGS[1]:-$TARGET_CFG}"
// outside apply (_HOMENET_IN_APPLY=0); failure is a bare exit 1 (set -e).
func cmdProbe(c *cli, args []string) int {
	e := c.newEngine()
	p := e.ProbeEnv(false)
	if _, ok := p.ProbeConnectivity(context.Background(), argOr(args, 0, e.Env.TargetCfg)); !ok {
		return 1
	}
	return 0
}

// cmdTestVerifyPolicy is the hidden `__test_verify_policy [cfg]`
// (homenet:3248-3250): _HOMENET_IN_APPLY=1, no probe-locked identity.
func cmdTestVerifyPolicy(c *cli, args []string) int {
	e := c.newEngine()
	p := e.ProbeEnv(true)
	v := runtime.PolicyEnv{Probe: p, OpenClashDir: e.Env.OpenClashDir, SecDir: e.Env.SecDir, RuntimeCoreSmart: e.Env.RuntimeCoreSmart}
	if !v.VerifyRuntimePolicy(context.Background(), argOr(args, 0, e.Env.TargetCfg), runtime.CoreIdentity{}) {
		return 1
	}
	return 0
}

// cmdTestLocateCfg is the hidden `__test_locate_cfg [in_apply] [cfg]`
// (homenet:3251-3257). in_apply defaults to "1"; like the Python helper only
// the literal "0" means "outside apply". Output format is byte-identical.
func cmdTestLocateCfg(c *cli, args []string) int {
	e := c.newEngine()
	p := e.ProbeEnv(false)
	inApply := argOr(args, 0, "1") != "0"
	id, errTok := runtime.Locate(context.Background(), p.Locate, inApply, argOr(args, 1, ""))
	if errTok != "" {
		c.stderr("err=" + errTok + "\n")
		return 1
	}
	c.stdout("pid=" + id.PID + "\tticks=" + id.Ticks + "\tcfg=" + id.Cfg + "\n")
	return 0
}

// applyGenerationArg parses the optional `--generation <id>` of apply.
// Without it the legacy behaviour (extra words ignored) is unchanged.
func applyGenerationArg(args []string) (string, bool) {
	if len(args) == 0 || args[0] != "--generation" {
		return "", true
	}
	if len(args) == 2 && compiler.ValidGenerationID(args[1]) {
		return args[1], true
	}
	return "", false
}
