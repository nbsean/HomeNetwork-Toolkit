package surface

import (
	"strconv"
	"strings"
)

// cmdBackup is `homenet backup list | verify <archive> | prune [--keep N]`
// (native since v2.0.0; same output lines and exit codes as the former
// script). verify is read-only; prune takes the engine lock.
func cmdBackup(c *cli, args []string) int {
	e := c.newEngine()
	defer e.Close()
	sub := argOr(args, 0, "")
	switch {
	case sub == "list" && len(args) == 1:
		return e.BackupList()
	case sub == "verify" && len(args) <= 2:
		arch := argOr(args, 1, "")
		if arch != "" && !strings.Contains(arch, "/") {
			arch = e.Env.BackupDir + "/" + arch
		}
		return e.BackupVerify(arch)
	case sub == "prune" && len(args) == 1:
		return e.BackupPrune(2)
	case sub == "prune" && len(args) == 3 && args[1] == "--keep":
		n, err := strconv.Atoi(args[2])
		if err != nil {
			n = 0
		}
		return e.BackupPrune(n)
	}
	c.err("用法: homenet backup list | verify <快照> | prune [--keep N]")
	return 1
}
