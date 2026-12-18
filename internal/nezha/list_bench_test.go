// SPDX-License-Identifier: GPL-3.0-or-later

package nezha

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// BenchmarkTargetList exercises the local processing of a single target,
// including permission and inventory checks, both transport digests, the
// export/status binding and last-known-good cache. The transport uses only
// in-memory fixtures. No remote latency or production timing is implied.
func BenchmarkTargetList(b *testing.B) {
	for _, phase := range []string{"unchanged", "bad-status-digest"} {
		b.Run(phase, func(b *testing.B) {
			panel := goodPanel(b)
			export, reason := ParseExport(panel.files[7], 7)
			if reason != "" {
				b.Fatal("invalid fixture")
			}
			status := `{"export_sha256":"` + export.SHA256 + `",` + goodStatus[1:]
			digest := platform.SHA256Hex([]byte(status))
			var mu sync.Mutex
			reads := 0
			call := func(ctx context.Context, url, tok string, body []byte) (platform.RPCReply, error) {
				var req pairTestRequest
				if err := json.Unmarshal(body, &req); err != nil {
					return platform.RPCReply{}, err
				}
				mu.Lock()
				defer mu.Unlock()
				if req.Params.Name == "fs.read" {
					reads++
					if req.Params.Args.Path == StatusPath {
						return pairTestFile(req.ID, status, digest), nil
					}
				}
				return panel.call(ctx, url, tok, body)
			}
			s := PullSpec{Etc: b.TempDir(), URL: testURL, Token: testTok, Whitelist: []int{7, 8}, Call: call, listTarget: 7,
				Now: func() time.Time { return time.Unix(1800000000, 0) }}
			if Pull(b.Context(), s).ResultCode != ResultOK {
				b.Fatal("warm cache")
			}
			want := ResultOK
			if phase == "bad-status-digest" {
				digest = "incorrect"
				want = ResultUnknown
			}
			reads = 0
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				panel.calls = panel.calls[:0]
				out := Pull(b.Context(), s)
				if out.ResultCode != want || len(panel.calls) != 3 || panel.calls[0] != "meta.whoami:" || panel.calls[1] != "server.list:" || panel.calls[2] != "fs.read:7" {
					b.Fatal("unexpected state or scope")
				}
			}
			b.StopTimer()
			if _, reason, err := ReadExport(s.Etc, 7); reason != "" || err != nil || reads != 2*b.N {
				b.Fatal("lost cache or unexpected reads")
			}
			b.ReportMetric(float64(reads)/float64(b.N), "reads/op")
		})
	}
}
