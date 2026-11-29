//go:build !linux

package platform

import "io"

// inheritedStdio is Linux-only; elsewhere RunInherit children get the null
// device (the engine targets OpenWrt/Linux).
func inheritedStdio() (io.Writer, io.Writer) { return nil, nil }
