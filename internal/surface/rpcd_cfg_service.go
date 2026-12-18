// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// A fixed set of public HTTPS resources. Never accept a URL from RPC.
func serviceTarget(key string) string {
	switch key {
	case "telegram":
		return "api.telegram.org/"
	case "connectivity":
		return "www.gstatic.com/generate_204"
	case "youtube":
		return "www.youtube.com/generate_204"
	case "netflix":
		return "www.netflix.com/"
	case "stream":
		return "open.spotify.com/"
	}
	return ""
}

func traceMemory() bool { return traceLimit() == "" }

func traceLimit() string {
	_, free, ok := platform.LoadPaths().Meminfo()
	kb, err := strconv.Atoi(free)
	if !ok || err != nil {
		return "unavailable"
	}
	if kb < 40*1024 {
		return "memory"
	}
	return ""
}

// Use only diagnostic counters, never stderr, headers or a response body.
// curl reports cumulative times. The proxy CONNECT status is separate from
// the endpoint HTTP status. Bind a live path only to the same curl socket.
func serviceRequest(ctx context.Context, ep policy.Endpoints, key string, sample func() []byte, idx *compiler.ReviewIndex) map[string]any {
	r := map[string]any{"http": 0, "phase": "unavailable"}
	target := serviceTarget(key)
	if target == "" || ep.MixedPort < 1 || ep.MixedPort > 65535 || ep.MixedConnectHost == "" {
		return r
	}
	proxy := "http://" + ep.MixedConnectHost + ":" + strconv.Itoa(ep.MixedPort)
	var auth []byte
	if ep.ProxyAuth != "" {
		auth = []byte(policy.CurlProxyUserLine(ep.ProxyAuth) + "\n")
	}
	args := []string{"-q", "-s", "-K", "-", "--noproxy", "", "--proxy", proxy, "--connect-timeout", "3", "--max-time", "5", "-o", "/dev/null", "-w", "%{http_code}|%{http_connect}|%{time_connect}|%{time_appconnect}|%{local_ip}|%{local_port}"}
	if key == "netflix" {
		args = append(args, "--max-filesize", "524288")
	} else {
		args = append(args, "--head")
	}
	start := time.Now()
	var live [2][]byte
	var stop, done chan struct{}
	if sample != nil {
		stop, done = make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			// Slow paths may not appear in /connections until after dialing.
			// Two half-size reads, only while the manual request is in flight.
			for i, wait := range []time.Duration{80, 480} {
				select {
				case <-stop:
					return
				case <-ctx.Done():
					return
				case <-time.After(wait * time.Millisecond):
					live[i] = sample()
				}
			}
		}()
	}
	out, _, rc, err := platform.ExecRunner{}.Run(ctx, "curl", append(args, "--", "https://"+target), auth)
	r["ms"] = time.Since(start).Milliseconds()
	if stop != nil {
		close(stop)
		<-done
	}
	if err != nil {
		return r
	}
	if rc != 0 {
		r["phase"] = runtime.ServiceError(rc)
	}
	fields := strings.Split(string(out), "|")
	if len(fields) != 6 {
		return r
	}
	code, _ := strconv.Atoi(fields[0])
	connect, _ := strconv.Atoi(fields[1])
	if connect >= 100 && connect < 600 {
		r["connect"] = connect
		if connect/100 != 2 && rc != 0 {
			r["phase"] = "proxy"
		}
	}
	if rc == 0 && code >= 100 && code < 600 {
		r["http"] = code
		delete(r, "phase")
	}
	for i, k := range []string{"tcp_ms", "tls_ms"} {
		if d, e := time.ParseDuration(fields[i+2] + "s"); e == nil && d > 0 && d <= 6*time.Second {
			r[k] = d.Milliseconds()
		}
	}
	host, _, _ := strings.Cut(target, "/")
	for _, raw := range live {
		if len(raw) == 0 || len(raw) > 16<<10 {
			continue
		}
		if match := runtime.ServicePath(idx, raw, start, host, fields[4], fields[5]); match != nil {
			r["match"] = match
			break
		}
	}
	return r
}

// Network review is read-only. Capture candidate paths before sending the
// manual probe. Keep them distinct from any confirmed live socket match.
func checkService(ctx context.Context, ep policy.Endpoints, key string, paths compiler.Paths, md compiler.Mode, get func(string) []byte) map[string]any {
	detail := key == "telegram" || key == "connectivity"
	var idx compiler.ReviewIndex
	var before map[string]any
	var sample func() []byte
	var gen string
	snapshot := func() map[string]any {
		if !traceMemory() || ctx.Err() != nil {
			return nil
		}
		h := runtime.ReviewHealth(idx, get("/proxies"))
		if h == nil {
			return nil
		}
		return map[string]any{"media": h["media"], "pins": h["pins"], "paths": h["paths"], "selected": h["selected"], "pool_health": h["pool_health"], "pool_at": h["pool_at"], "blocked": h["blocked"]}
	}
	limit := traceLimit()
	if limit == "" {
		gen = reviewGeneration(paths, md)
		limit = "generation"
	}
	if gen != "" {
		idx = compiler.IndexForReview(md.Intent.Doc)
		if detail {
			before = snapshot()
		}
		limit = "no_match"
		// The two reads run sequentially. serviceRequest joins the sampler
		// before we inspect limit. Do not repeat a missed observation.
		sample = func() []byte {
			if why := traceLimit(); why != "" {
				limit = why
				return nil
			}
			body := get("service-sample")
			switch {
			case body == nil:
				if limit == "no_match" {
					limit = "unavailable"
				}
			case len(body) == 0 || len(body) > 16<<10:
				limit = "table"
			}
			return body
		}
	}
	if ctx.Err() != nil || !reviewMemory(platform.LoadPaths()) {
		return map[string]any{"http": 0, "phase": "unavailable"}
	}
	r := serviceRequest(ctx, ep, key, sample, &idx)
	if before != nil || r["match"] != nil {
		// The selector alone cannot explain a failed request. Verify its
		// actual socket, explicit guard and generation before attributing it.
		match, _ := r["match"].(map[string]string)
		if before != nil {
			r["before"] = before
			if after := snapshot(); after != nil {
				r["after"] = after
			}
		} else if !detail && r["http"] == 0 && match["exit"] == "reject" && match["target"] != "" && match["target"] == serviceGroup(md.Intent.Doc, key) {
			blocked, _ := snapshot()["blocked"].(map[string]string)
			if why := blocked[match["target"]]; why != "" {
				r["group_state"] = why
			}
		}
		if why := traceLimit(); why != "" || reviewGeneration(paths, md) != gen {
			limit = why
			if limit == "" {
				limit = "generation"
			}
			delete(r, "match")
			delete(r, "before")
			delete(r, "after")
			delete(r, "group_state")
		} else if r["group_state"] != nil {
			return r
		}
	}
	if r["match"] == nil {
		r["observation"] = limit
	}
	// A separate local lookup is not evidence of which upstream the tunnel used.
	if ms, ok := r["ms"].(int64); ok && (detail || r["http"] == 0) && r["phase"] != "unavailable" && ctx.Err() == nil && ms < 3000 {
		host, _, _ := strings.Cut(serviceTarget(key), "/")
		t := time.Now()
		r["dns"] = runtime.DNSAnswer(host, false, get)
		r["dns_ms"] = time.Since(t).Milliseconds()
	}
	return r
}
