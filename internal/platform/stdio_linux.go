//go:build linux

package platform

import (
	"io"
	"os"
)

// Process fds 1 and 2, handed (never written) to RunInherit children so they
// share this process's stdout/stderr like a bash foreground job (exec passes
// an *os.File straight through as the child's fd; no pipe, no copy). Kept
// package-level so a finalizer can never close the real fds.
var inheritOut, inheritErr = os.NewFile(1, "fd1"), os.NewFile(2, "fd2")

func inheritedStdio() (io.Writer, io.Writer) { return inheritOut, inheritErr }
