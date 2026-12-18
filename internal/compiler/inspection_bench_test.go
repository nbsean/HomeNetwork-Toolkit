// SPDX-License-Identifier: GPL-3.0-or-later
package compiler

import (
	"context"
	"strconv"
	"testing"
)

func BenchmarkRuleInspection(b *testing.B) {
	for _, low := range []bool{true, false} {
		n := 150000
		if low {
			n = 9000
		}
		doc := fixtureDoc()
		delete(doc, "personal_ref")
		doc["rule_sets"] = []any{map[string]any{"id": "list", "behavior": "domain", "format": "text"}}
		doc["custom_rules"] = []any{map[string]any{"type": "RULE-SET", "value": "list", "target": "REJECT"}, map[string]any{"type": "DOMAIN-SUFFIX", "value": "example.invalid", "target": "DIRECT"}}
		data := make([]byte, 0, n*26)
		for i := 0; i < n; i++ {
			data = append(data, "+.a"...)
			data = strconv.AppendInt(data, int64(i), 10)
			data = append(data, ".example.invalid\n"...)
		}
		if low && len(data) > 256<<10 || len(data) > 4<<20 {
			b.Fatal("fixture exceeds cache controls")
		}
		read := func(name string) []byte {
			if name == "u-list.txt" {
				return data
			}
			return nil
		}
		q := "sub.a" + strconv.Itoa(n-1) + ".example.invalid"
		b.Run("query"+strconv.Itoa(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r := ReviewRoute(context.Background(), doc, q, low, read)
				if r.Index != 1 || r.Target != "REJECT" || r.Partial != low {
					b.Fatal(r)
				}
			}
		})
		b.Run("conflicts"+strconv.Itoa(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				f, _ := InspectLocalRules(context.Background(), doc, low, read, nil)
				if f[1].Kind != "conflict" || f[1].Matches[0].Count != n {
					b.Fatal(f)
				}
			}
		})
	}
}
