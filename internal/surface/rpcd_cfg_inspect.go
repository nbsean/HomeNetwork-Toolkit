// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// Use only provider definitions and pools from the validated local intent.
// No client-selected file path, URL, executable or write operation.
func inspectPlan(plan map[string]any) map[string]any {
	for k, v := range plan {
		switch k {
		case "inspect", "rules":
		case "sukka_reject", "business", "layered", "compare":
			if _, ok := v.(bool); !ok {
				return cfgErr(codeInvalidParam)
			}
		case "profile":
			if _, ok := v.(string); !ok {
				return cfgErr(codeInvalidParam)
			}
		case "disabled", "parts", "previous", "routes":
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
	stable, err := intent.ReadFence(dir)
	if err != nil {
		return cfgErr("E_RECOVERY_REQUIRED")
	}
	st, code := loadVault(dir)
	if code != "" {
		return cfgErr(code)
	}
	l, err := intent.Load(dir, st)
	if !stable() {
		return cfgErr(codeBusy)
	}
	rules, ok := plan["rules"].([]any)
	if err != nil || !l.Valid || !ok {
		return cfgErr(codeInvalidParam)
	}
	doc := l.Doc
	saved, _ := doc["custom_rules"].([]any)
	doc["custom_rules"] = rules
	apply := func(d, step map[string]any) {
		g := d["general"].(map[string]any)
		for k, key := range map[string]string{"disabled": "disabled_rules", "sukka_reject": "sukka_reject", "layered": "layered_rules", "profile": "rule_profile", "business": "business_rules", "parts": "business_parts"} {
			if val, ok := step[k]; ok {
				g[key] = val
			}
		}
		if val, ok := step["routes"]; ok {
			d["service_routes"] = val
		}
	}
	apply(doc, plan)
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
	slot, err := platform.LockHeavy(dir)
	if err != nil {
		return cfgErr(codeBusy)
	}
	defer slot.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	low, read, sites := inspectionReader(ctx)
	rows, partial := compiler.InspectLocalRules(ctx, res.Doc, low, read, sites)
	if plan["compare"] == true {
		var diff map[string]any
		if prev, ok := plan["previous"].(map[string]any); ok {
			before := maps.Clone(doc)
			before["general"] = maps.Clone(doc["general"].(map[string]any))
			apply(before, prev)
			old := intent.Validate(before, st)
			if len(old.Errors) > 0 {
				return cfgErr(codeInvalidParam)
			}
			diff = compiler.OrderDelta(old.Doc, res.Doc, rows)
		} else {
			diff = compiler.OrderPreview(res.Doc, rows)
		}
		diff["inspection"] = rows
		diff["partial"] = partial
		return diff
	}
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
			compiler.AttachRuleHits(res.Doc, rows, runtime.ReviewRules([]byte(body)))
		}
	}
	sources := compiler.SourceMatches(res.Doc)
	compiler.SuggestTidy(res.Doc, rows, sources, low || ctx.Err() != nil)
	return map[string]any{"sources": sources, "inspection": rows, "partial": partial, "low_memory": low}
}

func inspectionReader(ctx context.Context) (bool, compiler.CacheReader, compiler.GeoStream) {
	env := platform.LoadCLIEnv()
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
	stream := func(visit func(io.Reader) bool) bool {
		return ctx.Err() == nil && free() >= 24*1024 && platform.VisitInspectionCache(filepath.Join(env.OpenClashDir, "GeoSite.dat"), 6<<20, visit)
	}
	return low, read, stream
}

func runNetworkReview(p map[string]any) map[string]any {
	probe := p["dns_probe"] == true
	query, v6 := p["query"].(string), false
	if probe {
		// Only probes use this prefix. IPv6 literals may also start with aaaa:
		query, v6 = strings.CutPrefix(query, "aaaa:")
		if p["draft"] != nil || !intent.PublicDomain(strings.TrimSuffix(strings.ToLower(query), ".")) {
			return cfgErr(codeInvalidParam)
		}
	}
	if id, ok := strings.CutPrefix(p["query"].(string), "snapshot:"); ok {
		if !platform.RollbackSnapshotNameOK(id) || p["draft"] != nil {
			return cfgErr(codeInvalidParam)
		}
		env := platform.LoadCLIEnv()
		dir := platform.LoadPaths().SnapshotDir
		if dir != env.BackupDir {
			return cfgErr(codeInvalidParam)
		}
		result := policy.SnapshotReview(dir, filepath.Join(dir, id), env.RestoreRoot)
		if result == nil {
			return cfgErr(codeValidation)
		}
		return map[string]any{"comparison": result}
	}
	q := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(query), "."))
	traffic := q == "recovery:" && !probe
	if traffic {
		q = ""
	}
	key, service := strings.CutPrefix(q, "service:")
	if service {
		if probe || p["draft"] != nil || serviceTarget(key) == "" {
			return cfgErr(codeInvalidParam)
		}
	} else if q != "" && !intent.PublicDomain(q) {
		a, e := netip.ParseAddr(q)
		if e != nil || a.Zone() != "" {
			return cfgErr(codeInvalidParam)
		}
		q = a.String()
	}
	paths := compiler.DefaultPaths()
	md := compiler.DetectMode(paths.Etc)
	saved := md.Intent
	if !md.V4() || !saved.Valid {
		return cfgErr(codeInvalidParam)
	}
	slot, err := platform.LockHeavy(paths.Etc)
	if err != nil {
		return cfgErr(codeBusy)
	}
	defer slot.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	doc := saved.Doc
	if d, ok := p["draft"].(map[string]any); ok {
		v := intent.Validate(d, md.Vault)
		if q == "" || len(v.Errors) > 0 || v.SchemaNew {
			return cfgErr(codeInvalidParam)
		}
		doc = v.Doc
	}
	var ep policy.Endpoints
	var core string
	get, _ := controllerAction(ctx, false, &ep, &core)
	if service {
		return checkService(ctx, ep, key, paths, md, get)
	}
	if probe {
		return map[string]any{"dns": checkDNS(paths, md, q, v6, get)}
	}
	idx := compiler.IndexForReview(saved.Doc)

	if q == "" {
		health := runtime.ReviewHealth(idx, get("/proxies"))
		if health == nil && !reviewMemory(platform.LoadPaths()) {
			health = map[string]any{"low_memory": true}
		}
		if health != nil && health["low_memory"] != true {
			state := "unknown"
			m, err := compiler.Applied(paths.Staging)
			if err == nil {
				state = compiler.AppliedState(paths, md, m)
			}
			health["recovery_state"] = state
			if state == "applied" {
				st := loadMedia(paths, m.GenerationID, core)
				health["recovery"] = recoverySummary(st, time.Now().Unix())
				health["switches"] = st.Events
				if age := time.Now().Unix() - st.Watch.IncidentAt; age >= 0 && age <= 300 {
					switch st.Watch.Incident {
					case "stalled", "checked", "failed", "timeout", "unconfirmed":
						health["incident"] = map[string]any{"age": age, "result": st.Watch.Incident}
					}
				}
				if len(st.Fronts) > 0 {
					health["front_checks"] = st.Fronts
				}
				if traffic && (len(st.Events) > 0 || len(st.Fronts) > 0) {
					reads := 0
					packets := map[string]runtime.DatagramActivity{}
					health["traffic"] = runtime.RecoveryTraffic(&idx, st.Events, health, time.Now().Unix(), func() []byte {
						if reads > 0 {
							time.Sleep(200 * time.Millisecond)
						}
						reads++
						_, free, ok := platform.LoadPaths().Meminfo()
						kb, _ := strconv.Atoi(free)
						var body []byte
						if ok && kb >= 40*1024 && ctx.Err() == nil {
							body = get("front-streams")
						}
						if note := observationLimit(kb, ok, body); note != "" {
							health["observation_limit"] = note
						}
						return body
					}, packets)
					if len(packets) > 0 {
						health["datagrams"] = packets
					}
					if reads > 0 && reviewGeneration(paths, md) != m.GenerationID {
						health = map[string]any{"recovery_state": "unknown"}
					}
				}
			}
		}
		result := map[string]any{"health": health}
		if traffic {
			result["sub_cache"] = runtime.SubscriptionCacheUsage(platform.LoadCLIEnv().SecDir)
		}
		if _, err := os.Stat("/usr/bin/homenet-access"); os.IsNotExist(err) {
			result["access_missing"] = true
		}
		return result
	}
	state, stage := compiler.GenerationState(paths, md)
	var live, applied map[string]any
	var observed []compiler.ObservedRule
	var gen string
	if state == "applied" {
		if m, err := compiler.Applied(paths.Staging); err == nil {
			gen = m.GenerationID
			applied = saved.Doc
			data, rules := reviewPair(get("pair"))
			live = runtime.ReviewLive(idx, q, data)
			observed = runtime.ReviewRules(rules)
		}
	}
	low, read, sites := inspectionReader(ctx)
	preview, active := compiler.CompareRoutes(ctx, doc, q, low, compiler.ReviewCache(doc, applied, read), sites, observed, idx)
	if state == "applied" && (gen == "" || reviewGeneration(paths, md) != gen) {
		state, active, live = "unknown", nil, nil
		preview = compiler.RouteReview{Partial: true}
	}
	return map[string]any{"preview": preview, "active": active, "live": live, "low_memory": low, "state": state, "stage": stage}
}

// Describe this on-demand observation only. The larger diagnostic read
// can succeed even when the background flow sampler cannot use the table.
func observationLimit(kb int, ok bool, body []byte) string {
	switch {
	case !ok:
		return "unavailable"
	case kb < 40*1024:
		return "memory"
	case len(body) == 0:
		return "unavailable"
	case len(body) > 32<<10:
		return "table"
	}
	return ""
}

// A configuration saved but not yet applied must never label live paths.
// Only inspect the active manifest, without reading an unrelated draft.
func reviewGeneration(paths compiler.Paths, md compiler.Mode) string {
	m, err := compiler.Applied(paths.Staging)
	if err == nil && compiler.AppliedState(paths, md, m) == "applied" {
		return m.GenerationID
	}
	return ""
}

func checkDNS(paths compiler.Paths, md compiler.Mode, q string, v6 bool, get func(string) []byte) map[string]any {
	gen := reviewGeneration(paths, md)
	if gen == "" {
		return map[string]any{"result": runtime.DNSAnswer(q, v6, get), "incomplete": true}
	}
	r := runtime.ProbeDNSFamily(compiler.IndexForDNSReview(md.Intent.Doc), q, v6, get)
	if (r["path"] != nil || r["mixed"] != nil) && reviewGeneration(paths, md) != gen {
		return map[string]any{"result": r["result"], "incomplete": true}
	}
	return r
}

func reviewMemory(paths platform.Config) bool {
	_, avail, _ := paths.Meminfo()
	kb, _ := strconv.Atoi(avail)
	return kb >= 24*1024
}

// Resolve the running controller once, independent of the saved or staged
// config. Never use a draft, a user-provided endpoint or a CLI shell seam.
func controllerAction(ctx context.Context, unpin bool, dest *policy.Endpoints, core *string) (func(string) []byte, func(string) bool) {
	unavailable := func(string) []byte { return nil }
	paths := platform.LoadPaths()
	enough := func() bool {
		return ctx.Err() == nil && reviewMemory(paths)
	}

	if !enough() {
		return unavailable, nil
	}
	env := platform.LoadCLIEnv()
	rt, tok := runtime.Locate(ctx, runtime.LocateEnv{OpenClashDir: env.OpenClashDir, CoreBin: env.CoreBin, ProcRoot: paths.ProcDir}, true, "")
	if tok != "" {
		return unavailable, nil
	}
	ep, ok := controllerEndpoints(rt.Cfg)
	if !ok {
		return unavailable, nil
	}
	// A core can restart under the same applied configuration. Do not
	// interpret its selection against a previous process's counters.
	if core != nil {
		*core = rt.PID + ":" + rt.Ticks
	}
	if dest != nil {
		*dest = ep
	}
	return func(path string) []byte {
			if !enough() {
				return nil
			}
			if strings.HasPrefix(path, "/proxies/") && strings.Contains(path, "\x1e") {
				return controllerRequest(ctx, &ep, path, false, false)
			}
			if path == "pair" {
				return controllerRequest(ctx, &ep, "/connections", true, false)
			}
			raw := controllerRequest(ctx, &ep, path, false, false)
			if path == "service-sample" && raw != nil && len(raw) == 0 {
				return raw // size limit, distinct from a missing response
			}
			if strings.HasPrefix(path, "/proxies/") && strings.Contains(path, "/delay?timeout=3500&") {
				return recoveryBody(raw)
			}
			return checkedBody(raw, 2<<20)
		}, func(id string) bool {
			if unpin {
				return enough() && string(controllerRequest(ctx, &ep, "/proxies/"+policy.URLQuote(id), false, true)) == "\n204"
			}
			return enough() && string(controllerRequest(ctx, &ep, "/connections/"+id, false, false)) == "\n204"
		}
}

// Preserve only the core's error category. Neither an upstream body nor
// a local transport error can be interpreted as a positive delay.
func recoveryBody(raw []byte) []byte {
	switch {
	case bytes.HasSuffix(raw, []byte("\n504")):
		return []byte("timeout")
	case bytes.HasSuffix(raw, []byte("\n503")):
		return []byte("failed")
	}
	return checkedBody(raw, 65536)
}

// RS cannot occur unescaped in JSON. Fail closed on bad framing, and
// independently verify each HTTP status and decoded input ceiling.
func checkedBody(b []byte, limit int) []byte {
	body, ok := bytes.CutSuffix(b, []byte("\n200"))
	if !ok || len(body) > limit {
		return nil
	}
	return body
}
func reviewPair(b []byte) ([]byte, []byte) {
	conn, rest, ok := bytes.Cut(b, []byte{0x1e})
	rules, tail, end := bytes.Cut(rest, []byte{0x1e})
	if !ok || !end || len(tail) != 0 {
		return nil, nil
	}
	return checkedBody(conn, 2<<20), checkedBody(rules, 1<<20)
}

func runUnpin(p map[string]any) map[string]any        { return mediaAction(p, true) }
func runDNSReconnect(p map[string]any) map[string]any { return mediaAction(p, false) }
func mediaAction(p map[string]any, unpin bool) map[string]any {
	group, _ := p["group"].(string)
	if p["confirm"] != true || group != "AI" && group != "HQ_IP" && !runtime.MediaTarget(group) {
		return cfgErr(codeInvalidParam)
	}
	if unpin && !runtime.MediaTarget(group) {
		return cfgErr(codeInvalidParam)
	}
	paths := compiler.DefaultPaths()
	slot, err := platform.LockHeavy(paths.Etc)
	if err != nil {
		return cfgErr(codeBusy)
	}
	defer slot.Close()
	md := compiler.DetectMode(paths.Etc)
	if !md.V4() {
		return cfgErr(codeValidation)
	}
	gen := reviewGeneration(paths, md)
	if gen == "" {
		return cfgErr(codeConflict)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	get, closeOne := controllerAction(ctx, unpin, nil, nil)
	if closeOne == nil {
		return cfgErr(codeConflict)
	}
	// Revalidate after collecting live evidence, before the first action.
	// A batch is bounded to four local IDs under the same heavy lock.
	verified := false
	closeVerified := func(id string) bool {
		if !verified {
			verified = reviewGeneration(paths, md) == gen
		}
		return verified && closeOne(id)
	}
	idx := compiler.IndexForReview(md.Intent.Doc)
	m, _ := md.Intent.Doc["sensitive"].(map[string]any)
	if runtime.MediaTarget(group) {
		g, _ := md.Intent.Doc["general"].(map[string]any)
		m, _ = g["media_exits"].(map[string]any)
	}
	cfg, _ := m[strings.ToLower(group)].(map[string]any)
	if unpin {
		if !runtime.ReleaseMediaPin(idx, group, cfg, get, closeVerified) {
			return cfgErr(codeConflict)
		}
		return map[string]any{"complete": true}
	}
	count, ok := runtime.ReconnectDNS(idx, group, cfg, get, closeVerified)
	if !ok && count == 0 {
		return cfgErr(codeConflict)
	}
	return map[string]any{"closed": count, "complete": ok}
}
