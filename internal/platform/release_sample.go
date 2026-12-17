//go:build ignore

// SPDX-License-Identifier: GPL-3.0-or-later
// A small runner keeps the compiler test process out of children's RSS.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) != 5 {
		panic("use scripts/release-metrics.py")
	}
	work, root, etc, digest := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	type points struct {
		US  []int64 `json:"us"`
		RSS []int64 `json:"rss"`
	}
	variants := []string{"current"}
	if _, e := os.Stat(filepath.Join(work, "previous")); e == nil {
		variants = append(variants, "previous")
	}
	tasks := [][]string{{"sync", "--dry-run"}, {"__rpcd", "list"}, {"__rpcd", "call", "audit_v4"}}
	samples := make(map[string][]points)
	for _, v := range variants {
		samples[v] = make([]points, len(tasks))
	}
	for i := 0; i < 22; i++ {
		for task, args := range tasks {
			for j := range variants {
				v := variants[(i+j)%len(variants)]
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				c := exec.CommandContext(ctx, filepath.Join(work, v), args...)
				c.Dir = root
				c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "TZ=UTC", "HOME=" + root, "TMPDIR=" + root,
					"HOMENET_ETC=" + etc, "HOMENET_SHARE_DIR=" + root, "OPENCLASH_DIR=" + root + "/oc",
					"HOMENET_OPENCLASH_DIR=" + root + "/oc", "HOMENET_BACKUP_DIR=" + root + "/backup",
					"HOMENET_RUN_DIR=" + root + "/run"}
				if task == 2 {
					c.Stdin = bytes.NewBufferString("{}")
				}
				start := time.Now()
				raw, err := c.CombinedOutput()
				us := time.Since(start).Microseconds()
				cancel()
				if err != nil || len(raw) == 0 {
					panic(fmt.Sprintf("%s task %d failed", v, task))
				}
				if task != 0 {
					var resp map[string]any
					if json.Unmarshal(raw, &resp) != nil || len(resp) == 0 ||
						(task == 1 && resp["audit_v4"] == nil) ||
						(task == 2 && (resp["mode"] != "v4" || resp["ok"] != true || resp["pass"] != true)) {
						panic(fmt.Sprintf("%s task %d invalid result", v, task))
					}
				}
				if i >= 2 {
					p := &samples[v][task]
					p.US = append(p.US, us)
					p.RSS = append(p.RSS, c.ProcessState.SysUsage().(*syscall.Rusage).Maxrss)
				}
			}
		}
	}
	data, err := json.Marshal(map[string]any{"samples": samples, "fixture": digest})
	if err != nil || os.WriteFile(filepath.Join(work, "samples.json"), data, 0600) != nil {
		panic("cannot save sample metrics")
	}
}
