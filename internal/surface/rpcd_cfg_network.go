// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"bufio"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/inbound"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Only administrator sessions can request this snapshot. Addresses are
// candidates, not proof of an outside route. No public IP lookup service.
func publicCandidate(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Is4In6() || a.Zone() != "" {
		return false
	}
	if a.Is6() && a.As16()[0]>>5 != 1 {
		return false
	}
	for _, s := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 2001::/23 2001:db8::/32 2002::/16 3fff::/20") {
		if netip.MustParsePrefix(s).Contains(a) {
			return false
		}
	}
	return true
}
func accessHosts(raw string) (public, vpn []string) {
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || !strings.Contains(line, "scope global") || strings.Contains(line, " tentative") || strings.Contains(line, " deprecated") || strings.Contains(line, " dadfailed") || strings.Contains(line, " temporary") {
			continue
		}
		pf, err := netip.ParsePrefix(f[3])
		if err != nil {
			continue
		}
		a := pf.Addr()
		s := a.String()
		if seen[s] || a.Zone() != "" || a.Is4In6() {
			continue
		}
		seen[s] = true
		name := f[1]
		if strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "tailscale") || strings.HasPrefix(name, "zt") || strings.HasPrefix(name, "tun") {
			if a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
				vpn = append(vpn, s)
			}
		} else if publicCandidate(a) {
			public = append(public, s)
		}
	}
	return
}

// Read only individual DDNS options. A section may also contain secrets.
func inboundDDNS(get func(string) string) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < 16; i++ {
		key := "ddns.@service[" + strconv.Itoa(i) + "]"
		if get(key) == "" {
			break
		}
		if get(key+".enabled") != "1" {
			continue
		}
		host := get(key + ".lookup_host")
		if host == "" {
			host = get(key + ".domain")
		}
		if intent.PublicDomain(host) {
			out[host] = get(key+".use_ipv6") == "1"
		}
	}
	return out
}

func runInboundNetwork(p map[string]any) map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if id, ok := p["listener_id"].(string); ok {
		for _, l := range inbound.Listeners(readCfgView().Loaded.Doc) {
			if l.ID == id {
				return observedEntry(subCtlGet(ctx, "/connections"), l)
			}
		}
		return cfgErr(codeNotFound)
	}
	run := func(name string, args ...string) string {
		out, _, rc, err := platform.ExecRunner{}.Run(ctx, name, args, nil)
		if err != nil || rc != 0 {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	raw := run("ip", "-o", "addr", "show", "up")
	pub, vpn := accessHosts(raw)
	// Only public interface identities. Never request dump, private-key,
	// preshared-keys or peer endpoints, even for an administrator.
	var wg []string
	managed := map[string]string{}
	var access map[string]json.RawMessage
	_, active := os.Lstat("/etc/homenet/access.json")
	ready := os.IsNotExist(active) || (json.Unmarshal([]byte(run("/usr/bin/homenet-access", "gateway")), &access) == nil && len(access) > 0)
	for _, name := range strings.Fields(run("wg", "show", "interfaces")) {
		if name == "all" || strings.HasPrefix(name, "-") || len(wg) >= 16 {
			continue
		}
		if key := run("wg", "show", name, "public-key"); len(key) == 44 {
			if !ready {
				continue
			}
			if data, ok := access[name]; ok {
				managed[key] = string(data)
			} else if _, err := os.Lstat("/etc/homenet/wg-guard/" + name + ".json"); !os.IsNotExist(err) {
				continue
			}
			wg = append(wg, key)
		}
	}
	known := map[string]bool{}
	tunnels, _ := readCfgView().Loaded.Doc["tunnels"].([]any)
	for _, t := range tunnels {
		row, _ := t.(map[string]any)
		list, _ := row["cidrs"].([]any)
		for _, cidr := range list {
			s, _ := cidr.(string)
			prefix, e := netip.ParsePrefix(s)
			if e != nil {
				continue
			}
			for _, addr := range vpn {
				if prefix.Contains(netip.MustParseAddr(addr)) {
					known[addr] = true
				}
			}
		}
	}
	domains := inboundDDNS(func(k string) string { return run("uci", "-q", "get", k) })
	// A suggestion only, never reserve or open a port.
	used := map[int]bool{}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := os.Open("/proc/net/" + proto)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(b)
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 2 {
				continue
			}
			_, port, _ := strings.Cut(f[1], ":")
			if n, err := strconv.ParseUint(port, 16, 16); err == nil && n >= 24443 && n < 24543 {
				used[int(n)] = true
			}
		}
		b.Close()
		if sc.Err() != nil {
			return cfgErr(codeInternal)
		}
	}
	var ports []int
	for n := 24443; n < 24543 && len(ports) < 8; n++ {
		if !used[n] {
			ports = append(ports, n)
		}
	}
	return map[string]any{"available": raw != "", "addresses": pub, "vpn": vpn, "registered": known, "ddns": domains, "ports": ports,
		"wg": wg, "managed": managed, "probeHost": "www.baidu.com"}
}

type accessConnection struct {
	Metadata struct{ InboundName, SourceIP string }
	Download uint64
}

func connections(raw string) ([]accessConnection, bool) {
	var data struct{ Connections json.RawMessage }
	var entries []accessConnection
	body, ok := strings.CutSuffix(raw, "\n200")
	ok = ok && len(body) <= 2<<20 && json.Unmarshal([]byte(body), &data) == nil && json.Unmarshal(data.Connections, &entries) == nil
	return entries, ok
}

// Return only evidence for a saved enabled listener. No client address,
// destination, credentials, or connection history goes to the browser.
func observedEntry(raw string, l inbound.Listener) map[string]any {
	entries, ok := connections(raw)
	hit := false
	if ok {
		for _, c := range entries {
			if c.Metadata.InboundName != l.Name() || c.Download == 0 {
				continue
			}
			a, err := netip.ParseAddr(c.Metadata.SourceIP)
			if err == nil && a.IsGlobalUnicast() && (l.Mode == "local" || publicCandidate(a.Unmap())) {
				hit = true
				break
			}
		}
	}
	return map[string]any{"available": ok, "observed": hit}
}

// The component validates the current peer and revision under its own lock.
func runAccessGrant(p map[string]any) map[string]any {
	return accessCall("grant", p, 4096)
}
func runAccessManage(p map[string]any) map[string]any {
	return accessCall("manage", p["request"], 1024)
}
func accessCall(mode string, p any, limit int) map[string]any {
	b, _ := json.Marshal(p)
	if len(b) > limit {
		return cfgErr(codeInvalidParam)
	}
	out, errb, rc, e := platform.ExecRunner{}.Run(context.Background(), "/usr/bin/homenet-access", []string{mode}, b)
	if mode == "grant" && rc == 0 && e == nil && string(out) == "OK\n" {
		return map[string]any{}
	}
	var result map[string]any
	if e != nil || rc != 0 || json.Unmarshal(out, &result) != nil || result == nil {
		if string(errb) == "access: stale grant\n" {
			return cfgErr(codeConflict)
		}
		return cfgErr(codeValidation)
	}
	return result
}
