package policy

import (
	"io"
)

// goldenDispatch is the test-only router of the 102-case frozen golden
// (PR-G4 C5, ruling C4-e option B). It reproduces only the argument parsing
// and routing of the former secrets-engine.py main() and calls the real
// production command functions; no business logic lives here. Production
// RunEngine keeps safe-restore / create-snapshot / check-space only, so the
// usage/* cases and the --dry-run / --require-manifest / "--" filtering of
// the removed subcommands are checked against this dispatcher (expected
// consequence of option B, recorded in the blueprint and the PR body).
func goldenDispatch(args []string, stdin io.Reader) Result {
	if len(args) == 0 {
		return Result{
			ErrText: "usage: secrets-engine.py <merge-init|validate-url|gist-plan|safe-fetch|merge-rules|render|inspect-ports|safe-restore> ...\n",
			Code:    1,
		}
	}
	cmd := args[0]
	dryRun := containsArg(args, "--dry-run")
	rest := engineRestArgs(args[1:])
	switch {
	case cmd == "safe-restore" || cmd == "create-snapshot" || cmd == "check-space":
		return RunEngine(args, stdin)
	case cmd == "merge-init" && len(rest) == 2:
		return cmdMergeInit(rest[0], rest[1], dryRun)
	case cmd == "validate-url" && len(rest) == 1:
		return cmdValidateURLArg(rest[0])
	case cmd == "gist-plan" && len(rest) == 1:
		return cmdGistPlan(rest[0])
	case cmd == "safe-fetch" && len(rest) == 3:
		return cmdSafeFetch(rest[0], rest[1], rest[2])
	case cmd == "merge-rules" && len(rest) >= 3:
		return cmdMergeRules(rest[0], goldenRuleCandidates(rest[2:]), rest[1], dryRun)
	case cmd == "render" && len(rest) == 4:
		return cmdRender(rest[0], rest[1], rest[2], rest[3], dryRun)
	case cmd == "export-full" && (len(rest) == 3 || len(rest) == 4):
		return cmdExportFull(rest[0], rest[1], rest[2], goldenOptArg(rest, 3), dryRun)
	case cmd == "list-nodes" && len(rest) == 1:
		return cmdListNodes(rest[0])
	case cmd == "inspect-ports" && len(rest) == 1:
		return cmdInspectPorts(rest[0])
	}
	return goldenDispatchStaging(cmd, rest, stdin, dryRun)
}

// goldenDispatchStaging routes the staging / tx-state / update-vps-node
// subcommands (split only to respect the function length limit).
func goldenDispatchStaging(cmd string, rest []string, stdin io.Reader, dryRun bool) Result {
	switch {
	case cmd == "staging-publish" && len(rest) == 8:
		return cmdStagingPublish(rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7])
	case cmd == "staging-verify" && len(rest) == 6:
		return cmdStagingVerify(rest[0], rest[1], rest[2], rest[3], rest[4], rest[5])
	case cmd == "staging-promote" && len(rest) == 6:
		return cmdStagingPromote(rest[0], rest[1], rest[2], rest[3], rest[4], rest[5])
	case cmd == "staging-cleanup" && len(rest) == 2:
		return cmdStagingCleanup(rest[0], rest[1])
	case cmd == "tx-write-state" && (len(rest) == 4 || len(rest) == 5):
		return cmdTxWriteState(rest[0], rest[1], rest[2], rest[3], goldenOptArg(rest, 4))
	case cmd == "update-vps-node" && len(rest) == 2:
		return cmdUpdateVPSNode(stdin, rest[0], rest[1], dryRun)
	}
	return Result{ErrText: "[secrets-engine][ERR] 参数错误: " + cmd + "\n", Code: 1}
}

// goldenRuleCandidates drops the "--" separator from merge-rules candidates.
func goldenRuleCandidates(in []string) []string {
	out := make([]string, 0, len(in))
	for _, c := range in {
		if c != "--" {
			out = append(out, c)
		}
	}
	return out
}

// goldenOptArg returns rest[i] or "" (optional trailing positional).
func goldenOptArg(rest []string, i int) string {
	if len(rest) > i {
		return rest[i]
	}
	return ""
}
