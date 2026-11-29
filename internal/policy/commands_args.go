package policy

import (
	"strconv"
)

// Argument normalisers for the retained RunEngine subcommands, plus the
// validate-url output formatter (ruling C4-e (a): kept unexported without a
// production dispatch branch so the frozen golden checks production bytes).

// cmdValidateURLArg is only called by the golden test dispatcher
// (engine_golden_dispatch_test.go); kept so 15 golden cases check production bytes.
func cmdValidateURLArg(url string) Result {
	if ok, msg := ValidateGitHubURL(url); ok {
		return Result{OutText: "OK\n"}
	} else {
		return Result{ErrText: "INVALID: " + msg + "\n", Code: 1}
	}
}

func cmdCheckSpaceArgs(rest []string) (Result, bool) {
	minMiB, err := strconv.Atoi(rest[1])
	if err != nil {
		return Result{}, false
	}
	return cmdCheckSpace(rest[0], minMiB, rest[2:]), true
}

func cmdCreateSnapshotArgs(rest []string) (Result, bool) {
	minMiB, err := strconv.Atoi(rest[3])
	if err != nil {
		return Result{}, false
	}
	root := "/"
	if len(rest) == 10 {
		root = rest[9]
	}
	return cmdCreateSnapshot(rest[0], rest[1], rest[2], minMiB, rest[4], rest[5], rest[6], rest[7], rest[8], root), true
}
