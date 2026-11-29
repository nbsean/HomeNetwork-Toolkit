//go:build race

package txn

// raceEnabled: the race detector's shadow memory inflates RSS several-fold,
// so memory-budget assertions only run in the normal (non-race) test step.
const raceEnabled = true
