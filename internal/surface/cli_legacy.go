package surface

import (
	"os"
	"path/filepath"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// legacyBash is the fixed interpreter of the permanent exec-legacy routes
// (blueprint §1.1: syscall.Exec("/bin/bash", <share>/…/*.sh)).
const legacyBash = "/bin/bash"

// legacyScript builds an exec-legacy route for <share>/<rel>. passArgs
// mirrors homenet:3259-3261: backup and diag forward "${POS_ARGS[@]:1}"
// (global flags already removed), audit forwards nothing. The process image
// is replaced by bash running the script directly, so it can never recurse
// into the bash `homenet` front end.
func legacyScript(rel string, passArgs bool) func(c *cli, args []string) int {
	return func(c *cli, args []string) int {
		script := filepath.Join(platform.ShareDir(), filepath.FromSlash(rel))
		if st, err := os.Stat(script); err != nil || !st.Mode().IsRegular() {
			c.err("未找到 exec-legacy 脚本: " + script + "（请检查 HOMENET_SHARE_DIR 或安装包内容）")
			return 1
		}
		argv := []string{legacyBash, script}
		if passArgs {
			argv = append(argv, args...)
		}
		c.flush()
		err := platform.ExecReplace(legacyBash, argv, os.Environ())
		c.err("无法执行 " + legacyBash + " " + script + ": " + err.Error())
		return 1
	}
}
