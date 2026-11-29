package policy

import "os"

// Fault-injection seams (blueprint part 2 C4-a #3). These are the I/O
// failure points the Python reference covered with mock.patch on os.*;
// root CI cannot provoke them for real. Production values are bound
// directly to os.* here and nowhere else: the seams are unexported, are
// initialised only in this declaration, are never reassigned by non-test
// code and are never switched by environment or argument (enforced by
// cmd/homenet/arch_test.go TestFaultSeams*). Tests that replace one must
// restore it with t.Cleanup and must not call t.Parallel.
var (
	fsRename   = os.Rename
	fsChmod    = os.Chmod
	fsOpen     = os.Open
	fsOpenFile = os.OpenFile
	fsRemove   = os.Remove
	fsSync     = (*os.File).Sync
	fsWrite    = (*os.File).Write
)
