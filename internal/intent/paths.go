// SPDX-License-Identifier: GPL-3.0-or-later
package intent

import (
	"slices"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Fronts are terminals, never paths. References from nodes are checked
// after the complete document so that front membership can be checked too.
var frontSchema = schema{fields: []field{
	{key: "id", k: kID, flags: fReq, a: setFront}, labelField,
	{key: "members", k: kList, flags: fReq | fUniq, a: 1, b: 16, item: &field{k: kStr, a: 32}},
	{key: "fast_recovery", k: kBool},
	{key: "fallback", k: kEnum, flags: fReq, enum: &[]string{"reject", "standard", "direct"}},
}}
var exitSchema = schema{fields: []field{
	{key: "id", k: kID, flags: fReq, a: setExit}, labelField,
	{key: "members", k: kList, flags: fReq | fUniq, a: 1, b: 16, item: &field{k: kStr, a: 32}},
	{key: "fail_closed", k: kBool, flags: fReq},
	{key: "fast_recovery", k: kBool},
}, post: postMediaExit}
var autoSchema = schema{fields: []field{
	{key: "region", k: kEnum, enum: &Regions},
	{key: "mode", k: kEnum, enum: &nodeModes},
	{key: "exclude", k: kList, flags: fOmitAbs | fUniq, b: MaxSelfNodes, item: &field{k: kMember, a: setNode}},
}}

func isFrontRef(x any) bool {
	m, _ := x.(map[string]any)
	_, ok := m["front_group"]
	return ok && len(m) == 1
}

// PoolMembers is evaluated on each compilation. Derived IDs never become
// pinned members and cannot get stale when a node moves between regions.
func PoolMembers(pool map[string]any, nodes []any) []any {
	a, ok := pool["auto"].(map[string]any)
	if !ok {
		return intentList(pool["members"])
	}
	var ids []any
	for _, n := range nodes {
		m := asServiceMap(n)
		id, _ := m["id"].(string)
		if id != "" && (a["region"] == nil || a["region"] == m["region"]) && (a["mode"] == nil || a["mode"] == m["mode"]) && !slices.Contains(intentList(a["exclude"]), any(id)) {
			ids = append(ids, id)
		}
	}
	return ids
}

func (v *validator) subscriptionMember(path, ref string) {
	id, region, scoped := strings.Cut(ref, ":")
	v.member(path, id, v.sets[setAirport])
	if scoped && !slices.Contains(Regions, region) {
		v.add(path, vault.CodeEnum)
	}
}

func validatePaths(v *validator, out map[string]any, roles map[string]bool) {
	nodes := intentList(out["self_nodes"])
	byID := map[string]map[string]any{}
	if len(intentList(out["front_groups"])) > 0 {
		for _, raw := range nodes {
			n := asServiceMap(raw)
			id, _ := n["id"].(string)
			byID[id] = n
		}
	}
	direct := map[string]map[string]bool{}
	for i, raw := range intentList(out["front_groups"]) {
		g := asServiceMap(raw)
		id, _ := g["id"].(string)
		path := idx("front_groups", i)
		refs := map[string]bool{}
		direct[id] = refs
		if g["fallback"] == "standard" && !roles["standard"] {
			v.add(path+".fallback", vault.CodeRefMissing)
		}
		for j, item := range intentList(g["members"]) {
			s, _ := item.(string)
			kind, ref, _ := strings.Cut(s, ":")
			p := idx(path+".members", j)
			switch kind {
			case "node":
				n := byID[ref]
				if n == nil {
					v.add(p, vault.CodeRefMissing)
					continue
				}
				key, _ := n["node_ref"].(string)
				if n["mode"] != "direct" || n["via"] != nil || refs[key] {
					v.add(p, vault.CodeConflict)
				}
				refs[key] = true
			case "sub":
				v.subscriptionMember(p, ref)
			default:
				v.add(p, vault.CodeEnum)
			}
		}
	}
	check := func(path string, x any, n map[string]any) {
		id, ok := x.(string)
		if !ok {
			return
		}
		key, _ := n["node_ref"].(string)
		if !v.sets[setFront][id] {
			v.add(path, vault.CodeRefMissing)
		} else if direct[id][key] {
			v.add(path, vault.CodeConflict)
		}
	}
	for i, raw := range nodes {
		n := asServiceMap(raw)
		via := asServiceMap(n["via"])
		if via == nil {
			continue
		}
		p := idx("self_nodes", i) + ".via"
		check(p+".front_group", via["front_group"], n)
		if role, ok := via["role"].(string); ok && via["region"] != nil && !roles[role] {
			v.add(p+".role", vault.CodeRefMissing)
		}
	}
	for i, raw := range intentList(out["self_pools"]) {
		g := asServiceMap(raw)
		path := idx("self_pools", i)
		if g["front"] != nil && g["front_group"] != nil {
			v.add(path+".front_group", vault.CodeConflict)
		}
		if g["auto"] != nil && len(intentList(g["members"])) > 0 {
			v.add(path+".auto", vault.CodeConflict)
		}
		ids := PoolMembers(g, nodes)
		if g["members"] != nil && (len(ids) == 0 || len(ids) > MaxPoolMember) {
			v.add(path+".members", vault.CodeCount)
		}
		if g["front_group"] == nil {
			continue
		}
		for _, x := range ids {
			if id, ok := x.(string); ok {
				check(path+".front_group", g["front_group"], byID[id])
			}
		}
	}
}
