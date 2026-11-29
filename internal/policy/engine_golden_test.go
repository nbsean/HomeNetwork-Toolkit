package policy

import (
	"os"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// TestMain lets the policy test binary act as the bare engine for the
// frozen-golden gate (PR-G4, ruling C4-a.2): with POLICY_TEST_AS_ENGINE=1 it
// runs the test-side goldenDispatch (engine_golden_dispatch_test.go; it
// routes the retained subcommands to policy.RunEngine and the removed ones
// to the real production command functions) on argv[1:] and stdin and
// writes the exact
// stdout/stderr/exit-code triple, without going through `homenet __engine`.
// tests/engine_parity.py --go-test-binary <this> --golden
// internal/policy/testdata/engine-golden.json then compares all 102 cases
// byte for byte against the python output frozen before the python engine
// was removed. The marker is read only here, in test code.
func TestMain(m *testing.M) {
	if os.Getenv("POLICY_TEST_AS_ENGINE") == "1" {
		platform.SetUmask077() // same as surface.engineMain
		res := goldenDispatch(os.Args[1:], os.Stdin)
		os.Stdout.WriteString(res.OutText)
		os.Stderr.WriteString(res.ErrText)
		os.Exit(res.Code)
	}
	os.Exit(m.Run())
}
