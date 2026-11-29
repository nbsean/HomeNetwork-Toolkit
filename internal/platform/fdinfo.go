package platform

import "strings"

// FdinfoHoldsFlockWrite is the pure parser behind AdoptLockFD's primary
// evidence. Kernel format (fs/locks.c lock_get_status):
//
//	lock:\t<n>: FLOCK  ADVISORY  WRITE <pid> <maj>:<min>:<ino> <start> <end>
//
// show_fd_locks only prints locks whose file is this fd's own open file
// description, so once fstat(fd) matches task.lock an FLOCK+WRITE line proves
// the lock. Only lines starting with "lock:" are considered; each is split on
// whitespace and must contain both an FLOCK and a WRITE field. Neither <pid>
// (the original locker, i.e. the parent) nor <dev>:<ino> (may differ on
// OverlayFS) is compared.
func FdinfoHoldsFlockWrite(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "lock:") {
			continue
		}
		hasFlock, hasWrite := false, false
		for _, f := range strings.Fields(line) {
			switch f {
			case "FLOCK":
				hasFlock = true
			case "WRITE":
				hasWrite = true
			}
		}
		if hasFlock && hasWrite {
			return true
		}
	}
	return false
}
