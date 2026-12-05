package surface

import (
	"runtime/debug"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// cliMode is the blueprint §1.1 route kind: every CLI subcommand is either
// ported natively or permanently exec'd into its legacy bash script.
type cliMode uint8

const (
	modeNative cliMode = iota + 1
	modeExecLegacy
)

// cliRoute is one row of the CLI routing table.
type cliRoute struct {
	name string
	mode cliMode
	run  func(c *cli, args []string) int
}

// cliRoutes is the §1.1 CLI routing table. It is a fixed array literal that
// is never mutated (the compile-time table); lookup is by exact name, in the
// order of the bash dispatcher (homenet:3239-3263).
var cliRoutes = [...]cliRoute{
	{"menu", modeNative, cmdMenu},
	{"init", modeNative, cmdInit},
	{"sync", modeNative, cmdSync},
	{"apply", modeNative, cmdApply},
	{"doctor", modeNative, cmdDoctor},
	{"rollback", modeNative, cmdRollback},
	{"pull-vps", modeNative, cmdPullVPS},
	{"probe", modeNative, cmdProbe},
	{"__test_verify_policy", modeNative, cmdTestVerifyPolicy},
	{"__test_locate_cfg", modeNative, cmdTestLocateCfg},
	{"export", modeNative, cmdExport},
	{"intent", modeNative, cmdIntent},
	{"secret", modeNative, cmdSecret},
	{"adopt", modeNative, cmdAdopt}, // v1.6.0 PR C
	{"inbound", modeNative, cmdInbound},
	{"nezha", modeNative, cmdNezha},
	{"vps", modeNative, cmdVPS}, // T-C V2-5
	{"backup", modeExecLegacy, legacyScript("backup/backup-manager.sh", true)},
	{"audit", modeExecLegacy, legacyScript("security/security-audit.sh", false)},
	{"diag", modeExecLegacy, legacyScript("network/net-diag.sh", true)},
	{"help", modeNative, cmdHelp},
	{"-h", modeNative, cmdHelp},
	{"--help", modeNative, cmdHelp},
}

func lookupRoute(name string) (cliRoute, bool) {
	for _, r := range cliRoutes {
		if r.name == name {
			return r, true
		}
	}
	return cliRoute{}, false
}

// cliFlags is the parsed global flag set.
type cliFlags struct {
	dryRun, nonInteractive bool
	pos                    []string
}

// parseCLIFlags ports homenet:3229-3236: --dry-run / --non-interactive may
// appear anywhere and are removed; every other word is positional.
func parseCLIFlags(args []string) cliFlags {
	var f cliFlags
	for _, a := range args {
		switch a {
		case "--dry-run":
			f.dryRun = true
		case "--non-interactive":
			f.nonInteractive = true
		default:
			f.pos = append(f.pos, a)
		}
	}
	return f
}

// cliMain is the native CLI (blueprint §1.1 row 5). args excludes argv[0].
func cliMain(args []string) int {
	debug.SetMemoryLimit(64 << 20)
	platform.SetUmask077()
	f := parseCLIFlags(args)
	c := newCLI(f)
	defer c.flush()
	c.installSignals()
	name := ""
	if len(f.pos) > 0 {
		name = f.pos[0]
	}
	if name == "" {
		name = "menu" // bash ${POS_ARGS[0]:-menu}
	}
	r, ok := lookupRoute(name)
	if !ok {
		c.err("未知子命令: " + name + "（运行 ./homenet help 查看用法）")
		return 1
	}
	var rest []string
	if len(f.pos) > 1 {
		rest = f.pos[1:]
	}
	return r.run(c, rest)
}

func cmdHelp(c *cli, args []string) int {
	if len(args) == 1 && args[0] == "v4" { // T-C V2-5: separate section, cliUsage bytes unchanged
		c.stdout(cliUsageV4)
		return 0
	}
	c.stdout(cliUsage)
	return 0
}

// argOr is bash "${POS_ARGS[i]:-def}" on the post-command argument list.
func argOr(args []string, i int, def string) string {
	if i < len(args) && args[i] != "" {
		return args[i]
	}
	return def
}
