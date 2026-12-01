package surface

import (
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// envRefresh refreshes the status.env cache. probe=true is `homenet doctor
// --env`: the environment check with the serial -t probes, printing the
// env object as one JSON line (machine-readable; LuCI owns the wording),
// exit 1 only when the cache could not be written. probe=false is the
// silent refresh at the end of sync (no -t probes, never prints, the sync
// exit code is unchanged).
func envRefresh(c *cli, probe bool) int {
	env := platform.LoadCLIEnv()
	line, err := runtime.EnvRefresh(&env, probe)
	if !probe {
		return 0
	}
	c.stdout(line + "\n")
	if err != nil {
		return 1
	}
	return 0
}
