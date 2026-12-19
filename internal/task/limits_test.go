package task

import (
	"testing"
	"time"
)

func TestActionLimits(t *testing.T) {
	// Pin the public ceilings and the set of actions allowed time to recover.
	want := map[string]struct{ deadline, grace int }{
		"probe": {60, 0}, "sync": {180, 90}, "apply": {300, 90}, "rollback": {240, 90},
		"nezha_pull": {90, 0}, "vps_renew": {300, 0}, "vps_discover": {300, 0}, "vps_nodes": {300, 0},
		"adopt": {540, 90}, "adopt_restore": {240, 90}, "data_refresh": {330, 0}, "sub_update": {150, 0},
		"access_install": {300, 90},
	}
	for _, row := range actionLimits {
		expected, ok := want[row.action]
		if !ok {
			t.Fatalf("duplicate or unexpected action %q", row.action)
		}
		delete(want, row.action)
		d, known := Deadline(row.action)
		if !known || d != time.Duration(expected.deadline)*time.Second {
			t.Errorf("%s deadline %v, known %v", row.action, d, known)
		}
		_, w, ok := lookupLimits(row.action)
		if !ok || w < 0 || w > windDownCap || w != time.Duration(expected.grace)*time.Second {
			t.Errorf("%s wind-down %v, known %v", row.action, w, ok)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing limits %v", want)
	}
	for _, action := range []string{"", "unknown", "vps_deploy", "sync "} {
		if d, ok := Deadline(action); ok || d != 0 {
			t.Errorf("unexpected deadline for %q: %v, known %v", action, d, ok)
		}
		if _, w, ok := lookupLimits(action); ok || w != 0 {
			t.Errorf("unexpected wind-down for %q: %v, known %v", action, w, ok)
		}
	}
}
