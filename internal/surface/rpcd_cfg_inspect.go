// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"context"
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Use only provider definitions and pools from the validated local intent.
// No client-selected file path, URL, executable or write operation.
func inspectPlan(plan map[string]any) map[string]any {
	for k, v := range plan {
		switch k {
		case "inspect", "rules":
		case "profile":
			if _, ok := v.(string); !ok {
				return cfgErr(codeInvalidParam)
			}
		case "routes":
			if _, ok := v.(map[string]any); !ok {
				return cfgErr(codeInvalidParam)
			}
		case "remove":
			if _, ok := v.([]any); !ok {
				return cfgErr(codeInvalidParam)
			}
		default:
			return cfgErr(codeInvalidParam)
		}
	}
	dir := cfgDir()
	st, code := loadVault(dir)
	if code != "" {
		return cfgErr(code)
	}
	l, err := intent.Load(dir, st)
	rules, ok := plan["rules"].([]any)
	if err != nil || !l.Valid || !ok {
		return cfgErr(codeInvalidParam)
	}
	doc := l.Doc
	saved, _ := doc["custom_rules"].([]any)
	doc["custom_rules"] = rules
	if routes, ok := plan["routes"].(map[string]any); ok {
		doc["service_routes"] = routes
	}
	if profile, ok := plan["profile"].(string); ok {
		doc["general"].(map[string]any)["rule_profile"] = profile
	}
	res := intent.Validate(doc, st)
	if len(res.Errors) > 0 {
		return cfgErr(codeInvalidParam)
	}
	if ids, ok := plan["remove"].([]any); ok {
		remove := map[int]bool{}
		for _, v := range ids {
			n, _ := v.(json.Number)
			i, e := strconv.Atoi(n.String())
			if e != nil || i < 1 || i > len(rules) || remove[i] {
				return cfgErr(codeInvalidParam)
			}
			remove[i] = true
		}
		kept := []any{}
		for i, r := range rules {
			if !remove[i+1] {
				kept = append(kept, r)
			}
		}
		doc["custom_rules"] = kept
		after := intent.Validate(doc, st)
		if len(after.Errors) > 0 {
			return cfgErr(codeInvalidParam)
		}
		return map[string]any{"remaining": len(kept), "dns_changed": compiler.RuleDNSChanged(res.Doc, after.Doc)}
	}
	env := platform.LoadCLIEnv()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	remaining := 16 << 20
	mem := platform.LoadPaths()
	free := func() int {
		_, avail, _ := mem.Meminfo()
		kb, _ := strconv.Atoi(avail)
		return kb
	}
	low := free() < 80*1024
	if low {
		remaining = 256 << 10
	}
	read := func(name string) []byte {
		if ctx.Err() != nil || filepath.Base(name) != name {
			return nil
		}
		kb := free()
		if kb < 24*1024 || (!low && kb < 80*1024) {
			return nil
		}
		if name == "GeoSite.dat" {
			size := 16 << 20
			if low {
				size = 6 << 20
			}
			return platform.ReadInspectionCache(filepath.Join(env.OpenClashDir, name), size)
		}
		limit := min(remaining, 4<<20)
		if limit <= 0 {
			return nil
		}
		if low && strings.HasSuffix(name, ".mrs") {
			return nil
		}
		b := platform.ReadInspectionCache(filepath.Join(env.OpenClashDir, "rule_provider", name), limit)
		if strings.HasSuffix(name, ".mrs") {
			b = platform.DecodeDomainCache(ctx, env.CoreBin, b, limit)
		}
		remaining -= len(b)
		return b
	}
	rows, partial := compiler.InspectRules(ctx, res.Doc, low, read)
	current, _ := res.Doc["custom_rules"].([]any)
	same := slices.EqualFunc(saved, current, func(a, b any) bool {
		// Both inputs have passed the scalar-only custom rule schema.
		return maps.Equal(a.(map[string]any), b.(map[string]any))
	})
	if len(rows) > 0 && same && ctx.Err() == nil {
		// A cold curl/controller after a reload can take over a second on
		// low-memory routers. Keep this inside the overall inspection deadline.
		probe, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		if body, ok := strings.CutSuffix(subCtlGet(probe, "/rules"), "\n200"); ok && len(body) <= 1<<20 {
			compiler.AttachRuleHits(res.Doc, rows, []byte(body))
		}
	}
	return map[string]any{"inspection": rows, "partial": partial, "low_memory": low}
}
