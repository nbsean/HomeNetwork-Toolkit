package txn

import "github.com/nbsean/HomeNetwork-Toolkit/internal/policy"

// Fault-injection seam (blueprint part 2 C4-a, excluded case
// test_p04_restore_snapshot_conditional_network_reload_with_mock_init
// segment f). Bound directly to policy.SafeRestore here and nowhere else:
// unexported, initialised only in this declaration, never reassigned by
// non-test code and never switched by environment or argument (enforced by
// cmd/homenet/arch_test.go TestFaultSeams*). Tests that replace it must
// restore it with t.Cleanup and must not call t.Parallel.
var (
	policySafeRestore = policy.SafeRestore
)
