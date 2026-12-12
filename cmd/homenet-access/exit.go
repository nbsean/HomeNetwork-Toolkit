// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"encoding/json"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"strconv"
	"strings"
	"time"
)

type accessConnection struct {
	Metadata struct{ SourceIP string }
	Download uint64
	Chains   []string
}

func connections(raw string) ([]accessConnection, bool) {
	var data struct{ Connections json.RawMessage }
	var entries []accessConnection
	body, ok := strings.CutSuffix(raw, "\n200")
	ok = ok && len(body) <= 2<<20 && json.Unmarshal([]byte(body), &data) == nil && json.Unmarshal(data.Connections, &entries) == nil
	return entries, ok
}

// Classify returning connections only. No histories, destinations, hostnames,
// proxy names or raw controller data are returned.
func peerExit(h string) string {
	ep, reason := policy.ResolveEndpoints("/etc/openclash/HomeNet-v4.yaml")
	if reason != "" || (ep.CtrlConnectHost != "127.0.0.1" && ep.CtrlConnectHost != "::1") {
		return "unknown"
	}
	host := "127.0.0.1"
	if ep.CtrlConnectHost == "::1" {
		host = "[::1]"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	fetch := func(path string) string {
		header := "\n"
		if ep.Secret != "" {
			header = "Authorization: Bearer " + ep.Secret + "\n"
		}
		out, _, rc, err := platform.ExecRunner{}.Run(ctx, "curl", []string{"-q", "-s", "--connect-timeout", "2", "--max-time", "4", "--max-filesize", "2097152", "--noproxy", "*", "--header", "@-", "--write-out", "\n%{http_code}", "--", "http://" + host + ":" + strconv.Itoa(ep.CtrlPort) + path}, []byte(header))
		if err != nil || rc != 0 {
			return ""
		}
		return string(out)
	}
	return classifyExit(fetch, h)
}
func classifyExit(fetch func(string) string, h string) string {
	rows, ok := connections(fetch("/connections"))
	if !ok {
		return "unknown"
	}
	var proxies map[string]any
	result := "idle"
	for _, c := range rows {
		if c.Metadata.SourceIP != h || c.Download == 0 || len(c.Chains) == 0 {
			continue
		}
		kind := "proxy"
		name := c.Chains[0]
		if name != "DIRECT" && proxies == nil {
			var doc map[string]any
			if b, ok := strings.CutSuffix(fetch("/proxies"), "\n200"); ok && len(b) <= 2<<20 {
				if json.Unmarshal([]byte(b), &doc) != nil {
					return "unknown"
				}
			}
			proxies, _ = doc["proxies"].(map[string]any)
		}
		node, _ := proxies[name].(map[string]any)
		protocol, _ := node["type"].(string)
		if name != "DIRECT" && protocol == "" {
			return "unknown"
		}
		if name == "DIRECT" || strings.EqualFold(protocol, "direct") {
			kind = "direct"
		}
		if result != "idle" && result != kind {
			return "mixed"
		}
		result = kind
	}
	return result
}
