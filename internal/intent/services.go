// SPDX-License-Identifier: GPL-3.0-or-later

package intent

import (
	"compress/gzip"
	_ "embed"
	"io"
	"slices"
	"strings"
	"sync"
)

// Generated offline by scripts/service-families.cjs. A plain row lists
// completely covered services. A !row lists only additional partial intersections.
//
//go:embed service_catalog.gz
var catalogData string

var catalogOnce sync.Once
var serviceNames string
var serviceChildren, serviceOverlap map[string][]string

// The release check pairs the two original files byte for byte. Decode
// only for commands that actually use the catalog. Read through EOF to
// check gzip's CRC, and fail closed if the embedded resource is damaged.
func loadCatalog() {
	r, err := gzip.NewReader(strings.NewReader(catalogData))
	if err != nil {
		panic(err)
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, 65537))
	names, serviceFamilies, ok := strings.Cut(string(data), "\x00")
	if err != nil || len(data) > 65536 || !ok || names == "" {
		panic("invalid embedded service catalog")
	}
	serviceNames = names
	children, overlap := map[string][]string{}, map[string][]string{}
	for line := range strings.Lines(serviceFamilies) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if id, ok := strings.CutPrefix(f[0], "!"); ok {
			overlap[id] = f[1:]
		} else {
			children[f[0]] = f[1:]
			for _, child := range f[1:] {
				overlap[child] = nil
			}
		}
	}
	serviceChildren, serviceOverlap = children, overlap
}

func ServiceCovers(parent, child string) bool {
	catalogOnce.Do(loadCatalog)
	return slices.Contains(serviceChildren[parent], child)
}

// CoveredServices reports domain coverage, not a claim about the selected
// exit. Prefer the narrowest loaded provider, with a stable tie break.
func CoveredServices(providers map[string]string) map[string]string {
	catalogOnce.Do(loadCatalog)
	covered := map[string]string{}
	for parent, children := range serviceChildren {
		if _, ok := providers[parent+"_domain"]; !ok {
			continue
		}
		for _, child := range children {
			if _, ok := providers[child+"_domain"]; ok {
				continue
			}
			prev := covered[child]
			if prev == "" || ServiceRank(parent) < ServiceRank(prev) || ServiceRank(parent) == ServiceRank(prev) && parent < prev {
				covered[child] = parent
			}
		}
	}
	return covered
}

func ServiceOverlaps(child, other string) bool {
	catalogOnce.Do(loadCatalog)
	list, known := serviceOverlap[child]
	return !known || ServiceCovers(other, child) || ServiceCovers(child, other) || slices.Contains(list, other)
}

func ServiceRank(id string) int {
	catalogOnce.Do(loadCatalog)
	rank := 0
	for _, child := range serviceChildren[id] {
		rank = max(rank, 1+ServiceRank(child))
	}
	return rank
}

// MediaRoute is a closed service-only target. The regional path is
// selected explicitly and falls back to the existing streaming selector.
func MediaRoute(s string) bool { return s == "MEDIA_JP" || s == "MEDIA_HK" || s == "MEDIA_TW" }

var serviceDefaults = [...]struct{ id, target string }{
	{"openai", "AI"},
	{"anthropic", "AI"},
	{"paypal", "HQ_IP"},
	{"youtube", "YOUTUBE"},
	{"netflix", "NETFLIX"},
	{"spotify", "STREAM"},
	{"github", "PROXY"},
	{"google", "PROXY"},
	{"telegram", "PROXY"},
	{"microsoft", "DIRECT_FIRST"},
	{"apple", "DIRECT_FIRST"},
	{"bilibili", "DIRECT"},
}

func defaultTarget(id string) string {
	for _, t := range serviceDefaults {
		if t.id == id {
			return t.target
		}
	}
	return ""
}

// Only catalog services and named business features may be disabled.
// A stored exit remains validated even while its rule is disabled.
func disabledRules(raw any) (map[string]any, bool) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	for id, v := range m {
		if v != true {
			return nil, false
		}
		switch id {
		case "@ads", "@domestic", "@downloads", "@downloads_extra", "@apple_cdn", "@ms_cdn", "@steam_cn":
		default:
			if id == "cn" || id == "private" || id == "ads" || !KnownService(id) {
				return nil, false
			}
		}
	}
	return m, true
}

// PlanServices is a pure preview over draft IDs, never credentials. Return
// only the changes allowed by the selected parent(s). An explicit exception
// remains authoritative unless the caller accepts the proposed patch.
func PlanServices(p map[string]any) (map[string]any, bool) {
	catalogOnce.Do(loadCatalog)
	profile, ok1 := p["profile"].(string)
	target, ok2 := p["target"].(string)
	parent, ok3 := p["parent"].(string)
	pools, ok4 := p["pools"].([]any)
	routes, ok5 := p["routes"].(map[string]any)
	business, flag := p["business"].(bool)
	var disabled map[string]any
	fields := 5
	var exits []any
	if raw, has := p["exits"]; has {
		var ok bool
		exits, ok = raw.([]any)
		if !ok || len(exits) > 8 {
			return nil, false
		}
		fields++
	}
	if val, ok := p["disabled"]; ok {
		var valid bool
		disabled, valid = disabledRules(val)
		if !valid {
			return nil, false
		}
		fields++
	}
	if flag {
		fields++
	}
	if len(p) != fields || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !slices.Contains(ruleProfiles, profile) || len(pools) > MaxSelfPools || (parent != "" && !KnownService(parent)) {
		return nil, false
	}
	v := newValidator(nil)
	v.minimal = profile == "minimal"
	for _, item := range exits {
		id, ok := v.id("exit", item)
		if !ok {
			return nil, false
		}
		v.sets[setExit][id] = true
	}
	for _, pool := range pools {
		id, ok := v.id("pool", pool)
		if !ok {
			return nil, false
		}
		v.sets[setPool][id] = true
	}
	// An unsaved pool has no ID yet. Only this preview can reference it.
	if target == "pool:" && parent == "" && len(pools) < MaxSelfPools {
		v.sets[setPool][""] = true
	}
	if !(MediaRoute(target) && !v.minimal) && !v.ruleTarget("target", target) {
		return nil, false
	}
	checked := v.serviceRoutes("service_routes", routes)
	if len(v.errs) > 0 {
		return nil, false
	}
	owner := func(id string) string {
		if disabled[id] == true {
			return ""
		}
		base := defaultTarget(id)
		if v.minimal && streamTargets[base] {
			return ""
		}
		if value, ok := checked[id].(string); ok {
			return value
		}
		if business {
			switch id {
			case "apple-cn":
				return "DIRECT_FIRST"
			case "apple-update", "win-update":
				return "LOW_COST"
			}
		}
		return base
	}
	if parent != "" && owner(parent) != target {
		return nil, false
	}
	conflicts, take := map[string]string{}, map[string]string{}
	for id, children := range serviceChildren {
		if (parent != "" && parent != id) || owner(id) != target {
			continue
		}
		for _, child := range children {
			if from := owner(child); from == "" || from == target {
				continue
			}
			if prev := conflicts[child]; prev == "" || id < prev {
				conflicts[child] = id
			}
			take[child] = target
		}
	}
	return map[string]any{"conflicts": conflicts, "take": take}, true
}
