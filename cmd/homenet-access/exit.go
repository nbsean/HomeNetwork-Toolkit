// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

type accessConnection struct {
	Metadata         struct{ SourceIP string }
	Upload, Download uint64
	Chains           []string
}

func readController(raw []byte, to any) bool {
	body, ok := bytes.CutSuffix(raw, []byte("\n200"))
	return ok && len(body) <= 2<<20 && json.Unmarshal(body, to) == nil
}

// Classify returning connections only. No histories, destinations, hostnames,
// proxy names or raw controller data are returned.
func peerExit(h string) (string, string) {
	ep, reason := policy.ResolveEndpoints("/etc/openclash/HomeNet-v4.yaml")
	if reason != "" || (ep.CtrlConnectHost != "127.0.0.1" && ep.CtrlConnectHost != "::1") {
		return "unknown", "unknown"
	}
	host := "127.0.0.1"
	if ep.CtrlConnectHost == "::1" {
		host = "[::1]"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	fetch := func(path string) []byte {
		// Optional, local-only evidence. Keep the same floor as network
		// review and recheck it before the optional second controller read.
		_, avail, ok := (platform.Config{MeminfoPath: "/proc/meminfo"}).Meminfo()
		kb, err := strconv.Atoi(avail)
		if !ok || err != nil || kb < 24*1024 || ctx.Err() != nil {
			return nil
		}
		header := "\n"
		if ep.Secret != "" {
			header = "Authorization: Bearer " + ep.Secret + "\n"
		}
		out, _, rc, err := platform.ExecRunner{}.Run(ctx, "curl", []string{"-q", "-s", "--connect-timeout", "2", "--max-time", "4", "--max-filesize", "2097152", "--noproxy", "*", "--header", "@-", "--write-out", "\n%{http_code}", "--", "http://" + host + ":" + strconv.Itoa(ep.CtrlPort) + path}, []byte(header))
		if err != nil || rc != 0 {
			return nil
		}
		return out
	}
	return classifyExit(fetch, h)
}

// One bounded snapshot. Only a single matching connection with both
// counters positive is bidirectional. Traffic is never proof that an
// application succeeded or a LAN grant was enforced on the wire.
func classifyExit(fetch func(string) []byte, h string) (string, string) {
	var rows struct{ Connections []accessConnection }
	if !readController(fetch("/connections"), &rows) || rows.Connections == nil {
		return "unknown", "unknown"
	}
	var doc struct {
		Proxies map[string]struct{ Type string }
	}
	result, traffic := "idle", "idle"
	for _, c := range rows.Connections {
		if c.Metadata.SourceIP != h {
			continue
		}
		if c.Download == 0 {
			if c.Upload > 0 && traffic == "idle" {
				traffic = "sent"
			}
			continue
		}
		if c.Upload > 0 {
			traffic = "bidirectional"
		} else if traffic != "bidirectional" {
			traffic = "return"
		}
		if result == "unknown" {
			continue
		}
		if len(c.Chains) == 0 || c.Chains[0] == "" {
			result = "unknown"
			continue
		}
		kind := "proxy"
		name := c.Chains[0]
		if name != "DIRECT" && doc.Proxies == nil && !readController(fetch("/proxies"), &doc) {
			result = "unknown"
			continue
		}
		protocol := doc.Proxies[name].Type
		if name == "DIRECT" || strings.EqualFold(protocol, "direct") {
			kind = "direct"
		} else if protocol == "" || strings.EqualFold(protocol, "reject") {
			result = "unknown"
			continue
		}
		if result != "idle" && result != kind {
			result = "mixed"
		} else {
			result = kind
		}
	}
	return result, traffic
}
