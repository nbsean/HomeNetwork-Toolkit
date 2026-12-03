package surface

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// task_start_probe Contract v2 (B4): optional scope ("active" | "all") and
// groups (comma-separated group names, at most 4; rpcd task params are
// strings). scope=active probes only the current selection of Proxies and
// the AI / high-quality-IP groups (or the given groups), never a "test
// all" burst. Any call that carries scope or groups is rate-limited to one
// per probeCooldownS, server-side, through a small state file next to the
// env-check cache (tmpfs /tmp/homenet); a violation is E_RATE_LIMIT with
// retry_after_s. A v1 call without both keys keeps the v1 behaviour and
// no cooldown.

const (
	probeCooldownS = 60
	maxProbeGroups = 4
)

var activeProbeGroups = []string{"Proxies", "🤖 AI专用", "💎 高质量IP专用"}

func probeScopeOK(p map[string]string) bool {
	s, hasS := p["scope"]
	g, hasG := p["groups"]
	if hasS && s != "active" && s != "all" {
		return false
	}
	if !hasG {
		return true
	}
	list := strings.Split(g, ",")
	if s == "all" || len(list) > maxProbeGroups {
		return false
	}
	for _, x := range list {
		if x == "" || len(x) > 64 || strings.ContainsAny(x, "\x00\n\r/") {
			return false
		}
	}
	return true
}

// probeGroups is the runner's group list (nil = v1 / scope all).
func probeGroups(p map[string]string) []string {
	if g, ok := p["groups"]; ok {
		return strings.Split(g, ",")
	}
	if p["scope"] == "active" {
		return activeProbeGroups
	}
	return nil
}

// probeCooldown returns the seconds left (0 = allowed, stamp written). The
// stamp is a decimal unix time; an unreadable or future stamp is replaced.
func probeCooldown(p map[string]string, envCache string, now time.Time) int {
	_, s := p["scope"]
	_, g := p["groups"]
	if !s && !g {
		return 0
	}
	f := filepath.Join(filepath.Dir(envCache), "probe-cooldown")
	if b, err := platform.ReadRegularFile(f, 32); err == nil {
		if t, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			if d := now.Unix() - t; d >= 0 && d < probeCooldownS {
				return int(probeCooldownS - d)
			}
		}
	}
	if platform.EnsurePrivateDir(filepath.Dir(f)) == nil {
		_ = platform.WritePrivateFile(f, []byte(strconv.FormatInt(now.Unix(), 10)+"\n"))
	}
	return 0
}
