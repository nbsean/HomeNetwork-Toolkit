package task

import (
	"testing"
	"time"
)

// T-C V2-4: the read-only Nezha pull has a 90 s ceiling and, like probe,
// no wind-down (it writes nothing live).
func TestNezhaPullDeadlineAndNoWindDown(t *testing.T) {
	if d, ok := Deadline("nezha_pull"); !ok || d != 90*time.Second {
		t.Fatalf("nezha_pull deadline %v %v", d, ok)
	}
	if _, w, ok := lookupLimits("nezha_pull"); !ok || w != 0 {
		t.Fatalf("nezha_pull wind-down %v %v", w, ok)
	}
}
