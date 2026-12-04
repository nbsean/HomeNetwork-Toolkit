// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux && race

package surface

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// raceChildAtexitSleep shortens the race runtime's exit pause for the
// processes these tests re-exec (os.Args[0] as homenet: __rpcd, __task-run,
// CLI helpers). The runtime parses GORACE once at process start, before
// package init, so setting it here leaves this test process at the default
// (atexit_sleep_ms=1000) and only reaches the children, which inherit
// os.Environ(). Each child otherwise pauses 1 s on every clean exit. An
// explicit GORACE from the caller is kept untouched.
//
// 50 ms, not 0: with 0 a race whose second access lands after the child
// starts exiting is no longer reported, while 50 ms still reports one that
// lands 20 ms into exit (same as the default for that case).
const raceChildAtexitSleep = "atexit_sleep_ms=50"

// raceCanaryVar is written without synchronisation by the opt-in canary
// child below; nothing else touches it.
var raceCanaryVar int

func init() {
	if _, set := os.LookupEnv("GORACE"); !set {
		os.Setenv("GORACE", raceChildAtexitSleep)
	}
	switch os.Getenv("SURFACE_TEST_RACE_CANARY_CHILD") {
	case "early": // both accesses happen well before exit
		done := make(chan bool)
		go func() { raceCanaryVar = 1; time.Sleep(5 * time.Millisecond); done <- true }()
		time.Sleep(2 * time.Millisecond)
		raceCanaryVar = 2
		<-done
		os.Exit(0)
	case "late": // the second access lands 20 ms after the child starts exiting
		go func() { time.Sleep(20 * time.Millisecond); raceCanaryVar = 2 }()
		raceCanaryVar = 1
		os.Exit(0)
	}
}

// TestRaceChildCanary (opt-in: SURFACE_TEST_RACE_CANARY=1) re-execs this
// image with a deliberately racy child and requires the race detector to
// report it (exit 66) under the GORACE the children inherit.
func TestRaceChildCanary(t *testing.T) {
	if os.Getenv("SURFACE_TEST_RACE_CANARY") != "1" {
		t.Skip("opt-in: set SURFACE_TEST_RACE_CANARY=1")
	}
	for _, mode := range []string{"early", "late"} {
		cmd := exec.Command(os.Args[0], "-test.run=^$")
		cmd.Env = append(os.Environ(), "SURFACE_TEST_RACE_CANARY_CHILD="+mode)
		out, _ := cmd.CombinedOutput()
		if rc := cmd.ProcessState.ExitCode(); rc != 66 || !strings.Contains(string(out), "WARNING: DATA RACE") {
			t.Errorf("%s: race child exit=%d, want 66 with a DATA RACE report (GORACE=%q)", mode, rc, os.Getenv("GORACE"))
		}
	}
}
