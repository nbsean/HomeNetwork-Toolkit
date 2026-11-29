package platform

import "testing"

func TestRollbackSnapshotNameOK(t *testing.T) {
	for name, want := range map[string]bool{
		"openclash-backup-20260101-000001-1-abcdef01.tar.gz":   true,
		"openclash-backup-20260101-000000.tar.gz":              true, // legacy (test_router_fusion.py:303)
		"openclash-backup-20260101-000001-999-legacy01.tar.gz": true,
		"foo.tar.gz":                       false,
		"x":                                false,
		".":                                false,
		"..":                               false,
		"-openclash-backup-x.tar.gz":       false,
		"openclash-backup-x.tar.gz\n":      false,
		"openclash-backup-x\r.tar.gz":      false,
		"openclash-backup-\x7f.tar.gz":     false,
		"openclash-backup-.tar.gz":         false,
		"openclash-backup-x.tar.gz.sha256": false,
	} {
		if got := RollbackSnapshotNameOK(name); got != want {
			t.Errorf("RollbackSnapshotNameOK(%q) = %v, want %v", name, got, want)
		}
	}
}
