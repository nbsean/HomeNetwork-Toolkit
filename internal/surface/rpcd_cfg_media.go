// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

type mediaState struct {
	Watch      runtime.FlowWatch `json:"w,omitzero"`
	Generation string
	Events     map[string]runtime.MediaEvent
	Budgets    map[string]runtime.MediaBudget
	Fronts     map[string]runtime.MediaEvent `json:",omitempty"`
}

func mediaFile(p compiler.Paths) string { return filepath.Join(p.RunDir, "media.json") }

func loadMedia(p compiler.Paths, gen string) mediaState {
	var st mediaState
	b, err := platform.ReadRegularFile(mediaFile(p), 4096)
	if err == nil && json.Unmarshal(b, &st) == nil && st.Generation == gen && st.Events != nil {
		if st.Budgets == nil {
			st.Budgets = map[string]runtime.MediaBudget{}
		}
		return st
	}
	return mediaState{Generation: gen, Events: map[string]runtime.MediaEvent{}, Budgets: map[string]runtime.MediaBudget{}}
}

// Local one-shot worker. Observe only applied policies, independently of the
// browser. A busy router skips this sample instead of competing with an apply.
func checkMedia(op string) (code int) {
	hint := op != "__media-check"
	p := compiler.DefaultPaths()
	if taskBusy() {
		return
	}
	limit := 5 * time.Second
	if hint {
		limit = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	get, closeOne := reviewController(ctx)
	if closeOne == nil {
		return
	}
	slot, e := platform.LockHeavy(p.Etc)
	if e != nil {
		return
	}
	defer slot.Close()
	md := compiler.DetectMode(p.Etc)
	if !md.V4() {
		return
	}
	g, _ := md.Intent.Doc["general"].(map[string]any)
	exits := recoveryTargets(g, md.Intent.Doc)
	fronts, _ := md.Intent.Doc["front_groups"].([]any)
	if len(exits) == 0 && len(fronts) == 0 {
		return
	}
	m, e := compiler.Applied(p.Staging)
	if e != nil {
		return
	}
	if compiler.AppliedState(p, md, m) != "applied" {
		return
	}
	if platform.EnsurePrivateDir(p.RunDir) != nil {
		return
	}
	st := loadMedia(p, m.GenerationID)
	idx := compiler.IndexForReview(md.Intent.Doc)
	now := time.Now().Unix()

	var frontChanged, recheck, resumed, responsive, light bool
	var available func() int
	var idleWait bool
	if hint && len(idx.FastFronts) == 0 {
		return
	}
	if len(idx.FastFronts) > 0 {
		if st.Fronts == nil {
			st.Fronts = map[string]runtime.MediaEvent{}
		}
		var initial func(string) []byte
		mem := platform.LoadPaths()
		available = func() int {
			_, free, ok := mem.Meminfo()
			kb, err := strconv.Atoi(free)
			if !ok || err != nil {
				return 0
			}
			return kb
		}
		responsive, light, idleWait = frontCapacity(idx, available, func() {
			debug.FreeOSMemory()
			if op == "__media-burst" {
				// Allow a brief allocation spike to subside. This stays
				// within the existing two-second deadline.
				time.Sleep(125 * time.Millisecond)
			} else if !hint {
				// Do the already-required selection read before checking
				// headroom again. No extra sleep, request or worker.
				initial = frontSample(idx, get)
			}
		})
		if op == "__media-burst" {
			// Only arm a short follow-up from the validated, generation-scoped
			// snapshot. Do not run probes or DNS work in this worker.
			if !light && !responsive || !runtime.NoteBurst(idx, st.Fronts, st.Budgets, now, burstReader(available, get)) {
				return
			}
			if saveMedia(p, st) {
				return 10
			}
			return
		}
		if hint {
			if light && runtime.FrontHint(idx, st.Fronts, frontSample(idx, get)) {
				return 30
			}
			return
		}
		if initial == nil {
			initial = frontSample(idx, get)
		}
		frontChanged, recheck, resumed = runtime.ObserveFronts(idx, runtime.FrontChecks{
			Parallel: responsive, ShortRequests: responsive || light,
		}, st.Fronts, st.Budgets, now, initial, closeOne)
	}
	// Optional monitoring uses only the existing normal worker. Recheck
	// headroom before each local read and the single targeted request.
	st.Watch.Ready = func() bool {
		if frontChanged || ctx.Err() != nil {
			return false
		}
		_, free, ok := platform.LoadPaths().Meminfo()
		kb, err := strconv.Atoi(free)
		return ok && err == nil && kb >= 40*1024
	}
	changed := runtime.ObserveMedia(idx, &st.Watch, recheck, exits, st.Events, st.Budgets, now, mediaSample(idx, exits, get), closeOne)
	if changed || frontChanged {
		// Persist the backoff before the next worker uses a fresh deadline.
		if !saveMedia(p, st) {
			return 0
		}
	} else {
		recheck = false
	}
	if recheck && resumed && (light || responsive) {
		return 31
	}
	code = mediaDelay(idx, st, responsive, light, recheck, now, time.Now().Unix())
	// A transient dip early in the worker must not disable the next
	// observation for a whole idle interval. Never change this worker's
	// permissions, revive a discarded sample, or schedule a probe here.
	return idleFrontDelay(code, idleWait && ctx.Err() == nil, available)
}

// The optional end-of-sample read needs its own fresh headroom check.
func burstReader(available func() int, get func(string) []byte) func(string) []byte {
	return func(path string) []byte {
		if path == "front-burst-end" && available() < 32*1024 {
			return nil
		}
		return get(path)
	}
}

func idleFrontDelay(code int, idleWait bool, available func() int) int {
	if code == 20 && idleWait && available() >= 32*1024 {
		return 23
	}
	return code
}

// The init script shortens only the next sleep. Never retain a worker,
// controller token or lock while waiting between observations.
func mediaDelay(idx compiler.ReviewIndex, st mediaState, responsive, light, recheck bool, now, finished int64) int {
	busy, streaming := false, false
	next := 4
	for key, b := range st.Budgets {
		if b.Water != 0 && b.Tried == 0 && !idx.Weak {
			streaming = true
		}
		if b.Water == 0 || b.Due != 0 {
			busy = true
		}
		result := st.Events[key].Recheck
		// A successful probe is not a switch. Re-read the selection in
		// a fresh worker, even after the last permitted attempt.
		if runtime.RecoveryTarget(key) && b.Seen == now && (result == "checked" || result == "front_ok") {
			return 30
		}
		front := strings.HasPrefix(key, "front:")
		if b.Pending > 0 || b.Due > 0 && b.Due <= now+12 && (b.Tried < 4 || front || result == "timeout_retry" || result == "front_timeout_retry") {
			next = min(next, 3)
			// Do not add a full tick when a different group's work
			// already used most of this front's scheduled wait.
			if front && !idx.Weak && (light || responsive) && b.Due > now && b.Due <= finished+2 {
				// A serial recovery became due during another check. A
				// fresh worker will verify the selection and the deadline.
				// Do not spend this handoff on a different group's
				// normal transition. Reserve it for deferred landing
				// work or an otherwise sleeping worker.
				if light && b.Due <= finished && b.Suspect == "" && (!recheck || b.Pending > 0) {
					return 32
				}
				next = min(next, max(1, int(b.Due-finished)))
			}
		}
	}
	// Preserve a real transition, but let the bounded overdue handoff
	// above win when a different front came due during serial I/O.
	if recheck {
		if light && !responsive && !idx.Weak && serialPeerDue(idx, st, now, finished) {
			return 33
		}
		return 30
	}
	if next < 3 {
		return 10 + next
	}
	if next == 3 {
		return 10
	}
	// Only arm the local TCP hint after observing an opted-in front.
	if len(idx.FastFronts) > 0 && len(st.Fronts) > 0 && !busy {
		if streaming {
			return 21
		}
		if responsive {
			return 22
		}
		if light {
			return 23
		}
		return 20
	}
	return 0
}

// A verified rejection may have spent the next serial check's whole
// follow-up wait. Grant a timer hint only for the other, independent
// first check. The next worker still validates both selections and RAM.
func serialPeerDue(idx compiler.ReviewIndex, st mediaState, now, finished int64) bool {
	if len(idx.FastFronts) != 2 {
		return false
	}
	var down, due, pool string
	for group, order := range idx.FastFronts {
		pools := idx.FrontPools[group]
		if len(order) != 2 || len(pools) != 1 || pools[0] == "" || pools[0] == pool {
			return false
		}
		pool = pools[0]
		refs := idx.Paths[group]
		key := refs[group]
		e, b := st.Fronts[key], st.Budgets[key]
		if key == "" || e.To == "" || b.Pending != 0 || b.Tried != 0 {
			return false
		}
		switch {
		case order[0] == "REJECT" && refs["REJECT"] == "REJECT" && b.Switch == "REJECT" && refs[order[1]] == e.To &&
			b.Due > finished && b.Due <= finished+7:
			down = e.To
		case order[1] == "DIRECT" && refs["DIRECT"] == "DIRECT" && refs[order[0]] == e.To && b.Switch == "" &&
			e.Recheck == "pending" && b.Suspect != "" && b.Due > 0 && b.Due <= now && b.Due >= now-12:
			due = e.To
		}
	}
	return down != "" && due != "" && down != due
}

// Only the initial reading can authorize concurrent requests. Near the
// sampling threshold, return this worker's unused YAML heap to the OS once.
// The new reading must independently reach 32 MiB for the local sample.
// idleWait allows one final headroom read only after ordinary work is done.
func frontCapacity(idx compiler.ReviewIndex, available func() int, release func()) (parallel, light, idleWait bool) {
	if idx.Weak || len(idx.FastFronts) == 0 {
		return
	}
	kb := available()
	if kb >= 40*1024 {
		return true, false, false
	}
	if len(idx.FastFronts) <= 2 {
		for group := range idx.FastFronts {
			if len(idx.FrontPools[group]) == 1 {
				if kb >= 30*1024 && kb < 32*1024 {
					release()
					kb = available()
				}
				return false, kb >= 32*1024, kb >= 24*1024 && kb < 32*1024
			}
		}
	}
	return
}

// Derived on demand, never written to flash or the bounded media snapshot.
// Due is an eligibility time, not a promise of connectivity. Never publish
// traffic counters, sampled IDs, previous paths or controller responses.
func recoverySummary(st mediaState, now int64) map[string]any {
	out := map[string]any{}
	for k, b := range st.Budgets {
		e, ok := st.Events[k]
		if strings.HasPrefix(k, "front:") {
			e, ok = st.Fronts[k]
		}
		if !ok || e.To == "" || e.At > now || b.Tried < 0 || b.Due > now+180 || b.Tried == 0 && b.Due == 0 {
			continue
		}
		item := map[string]any{"attempts": b.Tried}
		if b.Due > 0 && (strings.HasPrefix(k, "front:") || b.Tried < 4 || b.Pending != 0 || e.Recheck == "timeout_retry" || e.Recheck == "front_timeout_retry") {
			item["wait"] = max(0, b.Due-now)
		}
		if e.At > 0 && e.To == "REJECT" {
			item["rejected_for"] = now - e.At
		}
		switch e.Recheck {
		case "front", "front_timeout", "timeout", "unconfirmed", "site", "checked":
			item["signal"] = e.Recheck
		case "landing":
			if !strings.HasPrefix(k, "front:") {
				item["signal"] = "failed"
			}
		case "timeout_retry", "front_timeout_retry":
			item["signal"] = strings.TrimSuffix(e.Recheck, "_retry")
		}
		out[k] = item
	}
	for key, e := range st.Events {
		if runtime.RecoveryTarget(key) && e.Retry && e.To != "" && e.At <= now && out[key] == nil {
			out[key] = map[string]any{"signal": "dns"}
		}
	}
	for key, s := range st.Watch.Paths {
		e := st.Events[key]
		if strings.HasPrefix(key, "pool:") {
			e = runtime.MediaEvent{}
			for owner, ev := range st.Events {
				if runtime.RecoveryTarget(owner) && ev.To == key && !ev.Retry && ev.At <= s.At {
					e = ev
					break
				}
			}
		} else if !runtime.RecoveryTarget(key) {
			continue
		}
		if e.Retry || !strings.HasPrefix(e.To, "pool:") || e.At > s.At || now < s.At || now-s.At > 45 || out[key] != nil {
			continue
		}
		switch s.Signal {
		case "stalled", "checked", "failed", "timeout", "unconfirmed":
			out[key] = map[string]any{"signal": s.Signal}
		}
	}
	return out
}

func saveMedia(p compiler.Paths, st mediaState) bool {
	st.Watch.Ready = nil
	b, err := json.Marshal(st)
	if len(b) > 4096 && len(st.Watch.Paths) > 0 {
		st.Watch.Paths = nil
		b, err = json.Marshal(st)
	}
	if len(b) > 4096 {
		// Monitoring state takes precedence over optional display history.
		for key, v := range st.Events {
			v.Previous = 0
			st.Events[key] = v
		}
		b, err = json.Marshal(st)
	}
	if len(b) > 4096 {
		// Many simultaneous outages. Keep the current routes, timestamps,
		// DNS retry flags and all probe budgets ahead of display history.
		for _, entries := range []map[string]runtime.MediaEvent{st.Events, st.Fronts} {
			for key, v := range entries {
				v.Previous, v.From = 0, ""
				entries[key] = v
			}
		}
		b, err = json.Marshal(st)
	}
	return err == nil && len(b) <= 4096 && platform.WriteFileAtomic(mediaFile(p), b, 0600) == nil
}

func recoveryTargets(g, doc map[string]any) map[string]any {
	out := map[string]any{}
	media, _ := g["media_exits"].(map[string]any)
	for k, v := range media {
		out[k] = v
	}
	groups, _ := doc["exit_groups"].([]any)
	for _, raw := range groups {
		cfg, _ := raw.(map[string]any)
		if cfg["fast_recovery"] == true {
			id, _ := cfg["id"].(string)
			out["exit:"+id] = cfg
		}
	}
	s, _ := doc["sensitive"].(map[string]any)
	for _, k := range []string{"ai", "hq_ip"} {
		cfg, _ := s[k].(map[string]any)
		if cfg["fast_recovery"] == true {
			out[k] = cfg
		}
	}
	return out
}

// Combine the initial reads only. All DNS cleanup checks need fresh data.
func mediaSample(idx compiler.ReviewIndex, exits map[string]any, get func(string) []byte) func(string) []byte {
	var paths []string
	for name, key := range idx.Targets {
		if exits[strings.ToLower(key)] != nil {
			paths = append(paths, "/proxies/"+policy.URLQuote(name))
			// Retain at most the original five first reads. Additional
			// groups go through the same bounded controller on demand.
			if len(paths) == 5 {
				break
			}
		}
	}
	if len(paths) < 2 {
		return get
	}
	return sampleOnce(paths, get)
}

// Prefetch up to two initial front selections. Subsequent authorization
// and cleanup checks must always re-read the live controller.
func frontSample(idx compiler.ReviewIndex, get func(string) []byte) func(string) []byte {
	if len(idx.FastFronts) > 2 {
		return get
	}
	var paths []string
	for name := range idx.FastFronts {
		paths = append(paths, "/proxies/"+policy.URLQuote(name))
	}
	return sampleOnce(paths, get)
}

func sampleOnce(paths []string, get func(string) []byte) func(string) []byte {
	// Keep the transport limit of three responses per invocation. Each
	// cached response may be read once; pre-probe validation always hits the core.
	samples := map[string][]byte{}
	for len(paths) > 0 {
		n := min(len(paths), 3)
		if n == 1 {
			// A single response is already status-checked. A record
			// separator here would otherwise hide a malformed tail.
			b := get(paths[0])
			if len(b) > 65536 || bytes.IndexByte(b, 30) >= 0 {
				b = nil
			}
			samples[paths[0]] = b
			break
		}
		parts := bytes.Split(get(strings.Join(paths[:n], "\x1e")), []byte{30})
		for i, path := range paths[:n] {
			samples[path] = nil
			if len(parts) == n+1 && len(parts[n]) == 0 {
				samples[path] = checkedBody(parts[i], 65536)
			}
		}
		paths = paths[n:]
	}
	return func(path string) []byte {
		if v, ok := samples[path]; ok {
			delete(samples, path)
			return v
		}
		return get(path)
	}
}

// Use the live mixed listener, including any explicit route overrides. A
// successful HTTPS response does not prove a subscription or playback right.
func checkService(ctx context.Context, ep policy.Endpoints, key string) []byte {
	url := map[string]string{"youtube": "www.youtube.com/generate_204", "netflix": "www.netflix.com/", "stream": "open.spotify.com/"}[key]
	if url == "" || ep.MixedPort < 1 || ep.MixedPort > 65535 || ep.MixedConnectHost == "" {
		return nil
	}
	proxy := "http://" + ep.MixedConnectHost + ":" + strconv.Itoa(ep.MixedPort)
	var auth []byte
	if ep.ProxyAuth != "" {
		auth = []byte(policy.CurlProxyUserLine(ep.ProxyAuth) + "\n")
	}
	args := []string{"-q", "-s", "-K", "-", "--noproxy", "", "--proxy", proxy, "--connect-timeout", "3", "--max-time", "5", "-o", "/dev/null", "-w", "%{http_code}"}
	// Netflix rejects HEAD with 405. Use a bounded GET without redirects.
	if key == "netflix" {
		args = append(args, "--max-filesize", "524288")
	} else {
		args = append(args, "--head")
	}
	out, _, rc, err := platform.ExecRunner{}.Run(ctx, "curl", append(args, "--", "https://"+url), auth)
	if err != nil {
		return nil
	}
	if rc != 0 {
		return []byte(serviceError(rc))
	}
	if len(out) != 3 {
		return nil
	}
	return out
}

// The manual request follows active routing. A dormant media group must
// not suppress retries for a service that was moved to another exit.
func serviceGroup(doc map[string]any, key string) string {
	id := key
	if id == "stream" {
		id = "spotify"
	}
	g, _ := doc["general"].(map[string]any)
	off, _ := g["disabled_rules"].(map[string]any)
	if off[id] == true || g["rule_profile"] == "minimal" {
		return ""
	}
	routes, _ := doc["service_routes"].(map[string]any)
	if t, _ := routes[id].(string); t != "" {
		if runtime.MediaTarget(t) {
			return t
		}
		return ""
	}
	return strings.ToUpper(key)
}

// Do not expose curl diagnostics, proxy details or addresses over RPC.
func serviceError(rc int) string {
	switch rc {
	case 5, 6:
		return "dns"
	case 28:
		return "timeout"
	case 35:
		return "tls"
	case 51, 60, 77, 90:
		return "certificate"
	}
	return "connect"
}
