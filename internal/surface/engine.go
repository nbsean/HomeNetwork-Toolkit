package surface

import (
	"os"
	"runtime/debug"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// engineMain runs the internal `homenet __engine <subcmd> ...` (safe-restore,
// create-snapshot, check-space; the python engine it once replaced is gone
// since PR-G4). The policy package returns the exact
// stdout/stderr/exit-code triple; this layer owns the single write. It writes
// staging/tx-state files, so it runs with the CLI memory limit and umask 077.
func engineMain(args []string) int {
	debug.SetMemoryLimit(64 << 20)
	platform.SetUmask077()
	res := policy.RunEngine(args, os.Stdin)
	if res.OutText != "" {
		_, _ = os.Stdout.WriteString(res.OutText)
	}
	if res.ErrText != "" {
		_, _ = os.Stderr.WriteString(res.ErrText)
	}
	return res.Code
}
