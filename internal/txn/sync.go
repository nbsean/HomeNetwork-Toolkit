package txn

import (
	"context"
)

// Sync compiles the v4 intent, runs the core precheck on the staged text
// and publishes the generation. It never touches the live files. A router
// without an intent ("unmanaged") or with an invalid one is refused with
// exit 1 (adopt the existing configuration or create a v4 configuration
// first).
func (e *Engine) Sync(ctx context.Context) int {
	md, ok, code := e.modeGate("sync")
	if !ok {
		return code
	}
	return e.syncV4(ctx, md)
}
