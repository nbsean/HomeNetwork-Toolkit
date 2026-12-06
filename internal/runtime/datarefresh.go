// SPDX-License-Identifier: GPL-3.0-or-later

package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// DataRefreshState is the recorded outcome of the last data refresh
// (v2.0.0; written by txn.DataRefresh, read by status, doctor and the
// console): closed tokens only.
type DataRefreshState struct {
	At      string `json:"at"`
	Geo     string `json:"geo"`
	LGBM    string `json:"lgbm"`
	PIDSame bool   `json:"pid_same"`
	Reason  string `json:"reason,omitempty"`
}

// DataRefreshFile is the state file under the HomeNet config directory.
func DataRefreshFile(etc string) string { return filepath.Join(etc, "cache", "data-refresh.json") }

// ReadDataRefresh reads the recorded outcome (ok=false when absent).
func ReadDataRefresh(etc string) (DataRefreshState, bool) {
	var st DataRefreshState
	b, err := platform.ReadRegularFile(DataRefreshFile(etc), 4096)
	if err != nil || json.Unmarshal(b, &st) != nil || st.At == "" {
		return DataRefreshState{}, false
	}
	return st, true
}

// CronMarker tags the homenet-owned weekly refresh line in root's crontab.
const CronMarker = "# homenet-data-refresh"

// CronTab is root's crontab (seam: HOMENET_CRONTAB).
func CronTab() string {
	if p := os.Getenv("HOMENET_CRONTAB"); p != "" {
		return p
	}
	return "/etc/crontabs/root"
}

// dataRefreshObject is status.data_refresh.
func dataRefreshObject() map[string]any {
	b, _ := os.ReadFile(CronTab())
	out := map[string]any{"scheduled": strings.Contains(string(b), CronMarker), "last": nil}
	if st, ok := ReadDataRefresh(platform.EtcDir()); ok {
		out["last"] = st
	}
	return out
}
