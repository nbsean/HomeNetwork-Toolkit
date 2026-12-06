// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// v1.6.0 PR C: read-only adoption preview of the active OpenClash
// configuration (decision D3). adopt_preview reads the source config named
// by openclash.config.config_path, a fixed set of openclash.config UCI keys
// and three hook counts; it writes nothing, spawns nothing but uci reads,
// and returns only the redacted report (never the plan, never a credential).
// This file must not import txn or task.

var cfgAdoptMethods = map[string]cfgMethod{
	"adopt_preview": {params: map[string]paramSpec{}, run: runAdoptPreview},
}

func adoptSignatures() map[string]any {
	return map[string]any{"adopt_preview": map[string]any{}}
}

// adoptUCIKeys are the openclash.config keys the preview reads (the managed
// set plus the invariants and the custom DNS switch).
func adoptUCIKeys() []string {
	keys := []string{"router_self_proxy", "enable_redirect_dns", "config_path", "en_mode", "core_type", "smart_enable"}
	for _, kv := range compiler.UCIManaged() {
		keys = append(keys, kv[0])
	}
	return keys
}

func adoptEnv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func adoptUCI(key string) (string, bool) {
	out, _, code, err := platform.ExecRunner{}.Run(context.Background(), "uci", []string{"-q", "get", key}, nil)
	if err != nil || code != 0 {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

// readAdoptInput gathers the adoption input from the router (read-only).
// cfgPath overrides the configured source file (CLI --config).
func readAdoptInput(cfgPath string) (compiler.AdoptInput, string) {
	uci := map[string]string{}
	for _, k := range adoptUCIKeys() {
		if v, ok := adoptUCI("openclash.config." + k); ok {
			uci[k] = v
		}
	}
	if cfgPath == "" {
		cfgPath = uci["config_path"]
	}
	if cfgPath == "" {
		return compiler.AdoptInput{}, "config_missing"
	}
	b, err := platform.ReadRegularFile(cfgPath, 4<<20)
	if err != nil {
		return compiler.AdoptInput{}, "config_missing"
	}
	in := compiler.AdoptInput{Config: b, UCI: uci}
	in.Hooks.OverwriteLines = countCodeLines(adoptEnv("HOMENET_OC_OVERWRITE", "/etc/openclash/custom/openclash_custom_overwrite.sh"))
	in.Hooks.DNSServers = countEnabledDNSServers()
	if v, ok := adoptUCI("dhcp.@dnsmasq[0].server"); ok && v != "" {
		in.Hooks.DnsmasqServers = len(strings.Fields(v))
	}
	in.Running = runningCopy(cfgPath)
	in.ProviderFiles = providerFiles(b, in.Running)
	in.Subscriptions = subscribeEntries()
	return in, ""
}

// subscribeEntries reads the enabled OpenClash subscription entries
// (openclash.@config_subscribe[*]: name -> address). Values stay in memory;
// the adoption report only carries hashes.
func subscribeEntries() map[string]string {
	out, _, code, err := platform.ExecRunner{}.Run(context.Background(), "uci", []string{"-q", "show", "openclash"}, nil)
	if err != nil || code != 0 {
		return nil
	}
	type ent struct{ name, addr, enabled string }
	secs := map[string]*ent{}
	for _, l := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimPrefix(l, "openclash."), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, "'")
		sec, opt, hasOpt := strings.Cut(k, ".")
		if !hasOpt {
			if v == "config_subscribe" {
				secs[sec] = &ent{enabled: "1"}
			}
			continue
		}
		if e := secs[sec]; e != nil {
			switch opt {
			case "name":
				e.name = v
			case "address":
				e.addr = v
			case "enabled":
				e.enabled = v
			}
		}
	}
	m := map[string]string{}
	for _, e := range secs {
		if e.enabled != "0" && e.name != "" && e.addr != "" {
			m[e.name] = e.addr
		}
	}
	return m
}

func countCodeLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" && !strings.HasPrefix(s, "#") {
			n++
		}
	}
	return n
}

// countEnabledDNSServers counts openclash dns_servers sections with enabled=1.
func countEnabledDNSServers() int {
	out, _, code, err := platform.ExecRunner{}.Run(context.Background(), "uci", []string{"-q", "show", "openclash"}, nil)
	if err != nil || code != 0 {
		return 0
	}
	secs := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasSuffix(l, "=dns_servers") {
			secs[strings.TrimSuffix(strings.TrimPrefix(l, "openclash."), "=dns_servers")] = true
		}
	}
	n := 0
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && strings.HasSuffix(k, ".enabled") && strings.Trim(v, "'") == "1" {
			if secs[strings.TrimSuffix(strings.TrimPrefix(k, "openclash."), ".enabled")] {
				n++
			}
		}
	}
	return n
}

// runningCopy reads the running copy of the config (OpenClash writes it
// into its directory under the source's base name); the adoption compares
// rule provider names (injected ones are reported, never adopted).
// providerFiles reads the cached files of the self-hosted providers (v1.6.0
// PR V); only regular files under the OpenClash directory, no "..".
func providerFiles(src, run []byte) map[string][]byte {
	dir := adoptEnv("HOMENET_OC_DIR", "/etc/openclash")
	out := map[string][]byte{}
	for name, p := range compiler.SelfHostedProviderPaths(src, run) {
		if strings.Contains(p, "..") {
			continue
		}
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, p)
		}
		if !strings.HasPrefix(p, dir+"/") {
			continue
		}
		if b, err := platform.ReadRegularFile(p, 1<<20); err == nil {
			out[name] = b
		}
	}
	return out
}

func runningCopy(src string) []byte {
	run := filepath.Join(adoptEnv("HOMENET_OC_DIR", "/etc/openclash"), filepath.Base(src))
	if run == src {
		return nil
	}
	b, _ := platform.ReadRegularFile(run, 4<<20)
	return b
}

func runAdoptPreview(_ map[string]any) map[string]any {
	in, code := readAdoptInput("")
	if code != "" {
		return cfgErr(codeNotFound)
	}
	ad := compiler.Adopt(in)
	if len(ad.Errors) > 0 {
		return cfgErr(codeValidation, ad.Errors...)
	}
	return map[string]any{"report": ad.Report}
}
