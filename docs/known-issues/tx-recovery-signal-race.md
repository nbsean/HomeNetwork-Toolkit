<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Known issue: apply recovery signal race (fixed)

> Note (PR-G4): since G4 there is no python engine and no bash `homenet`; the native Go transaction layer (`internal/txn`) carries the fix (blueprint part 2 B.9). The text below is kept as the historical record.

Status: fixed in the bash orchestration of `homenet` (`_tx_run_recovery`).

## Symptom

`tests/test_transaction_atomicity.py::test_f02_phase_failures_signals_sigkill_and_exit_3`
scenario F (SIGTERM, then SIGINT 20 ms later, during `apply`) once returned
`-2` instead of `2` (one GitHub Actions run, first attempt,
`HOMENET_ENGINE=go`). The output showed a complete snapshot restore with no
`[homenet][WARN]` line, so bash was killed by SIGINT after recovery finished
but before it printed `APPLY_FAILED_RESTORED` and ran `exit 2`.

## Root cause

- bash runs a trap only between foreground commands. A signal that arrives
  while bash is blocked on a foreground child (engine call, init script)
  stays pending until that child exits.
- `_tx_run_recovery` used to run `trap - INT TERM EXIT` just before
  `exit 2` / `exit 3`. A still-pending INT/TERM was then delivered with its
  default disposition and killed the shell.
- The test signals the bash PID only, so the engine processes never receive
  these signals.

## Why `HOMENET_ENGINE=go` exposes it

- python: the `tx-write-state` call that follows the start marker takes
  more than 100 ms. Both signals usually land on that one foreground child
  and run their traps before any trap reset.
- go: the same call takes a few ms, so TERM is handled inside `wait` and
  starts recovery. INT can then land on a later fast child inside recovery
  and stay pending until the reset.
- The engines behave identically. Only the timing changes, and the race can
  in principle happen in python mode too.

## Fix

In both recovery branches, `trap - INT TERM EXIT` became
`trap '' INT TERM; trap - EXIT`. Repeated INT/TERM signals are ignored from
the end of recovery until the process exits. Exit codes 2/3, the `pending`
marker and `tx-state.json` semantics are unchanged. The successful-commit
path is untouched.

## Design requirement for PR-G3 (native Go transaction layer)

Once recovery has started, the transaction owner must block repeated
SIGINT/SIGTERM until the process exits. A duplicate signal must never
terminate the process between recovery completion and the final exit code,
and must never re-enter recovery. In Go, keep `signal.Notify` installed (or
switch to `signal.Ignore`) until after the final exit code is decided. Never
call `signal.Reset`/`signal.Stop` before the process exits.

---

This document is licensed under GPL-3.0-or-later.
