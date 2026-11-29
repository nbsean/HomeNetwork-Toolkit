package platform

import (
	"os"
	"strconv"
	"strings"
)

// PeakRSSKiB is this process image's peak resident set size (VmHWM from
// /proc/self/status, -1 if unavailable): the blueprint §1.3 memory evidence.
// VmHWM belongs to the current mm, unlike getrusage ru_maxrss which is
// preserved across fork+execve and would include the parent's peak.
func PeakRSSKiB() int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return -1
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(ln, "VmHWM:"); ok {
			f := strings.Fields(rest)
			if len(f) > 0 {
				if n, err := strconv.ParseInt(f[0], 10, 64); err == nil {
					return n
				}
			}
		}
	}
	return -1
}
