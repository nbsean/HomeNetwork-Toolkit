package surface

import (
	"os"
	"runtime/debug"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// engineMain is the internal `homenet __engine` kept for the packaged
// backup script only (verify) until `homenet backup` is native:
//
//	__engine safe-restore <backup_dir> <archive> <restore_root> [--dry-run] [--require-manifest]
//	__engine create-snapshot <backup_dir> <snap_root> <openclash_dir> <min_free_mib> <restore_root> <live_cfg>
func engineMain(args []string) int {
	debug.SetMemoryLimit(64 << 20)
	platform.SetUmask077()
	var res policy.Result
	switch {
	case len(args) >= 4 && args[0] == "safe-restore":
		dry, req := false, false
		for _, f := range args[4:] {
			switch f {
			case "--dry-run":
				dry = true
			case "--require-manifest":
				req = true
			default:
				return engineUsage()
			}
		}
		res = policy.SafeRestore(args[1], args[2], args[3], dry, req)
	case len(args) == 7 && args[0] == "create-snapshot":
		n, err := strconv.Atoi(args[4])
		if err != nil {
			return engineUsage()
		}
		res = policy.CreateSnapshot(args[1], args[2], args[3], n, args[6], args[5])
	default:
		return engineUsage()
	}
	if res.OutText != "" {
		_, _ = os.Stdout.WriteString(res.OutText)
	}
	if res.ErrText != "" {
		_, _ = os.Stderr.WriteString(res.ErrText)
	}
	return res.Code
}

func engineUsage() int {
	_, _ = os.Stderr.WriteString("usage: homenet __engine <safe-restore|create-snapshot> ...\n")
	return 1
}
