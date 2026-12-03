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
// per probeCooldownS, server-side, through small state files next to the
// env-check cache (tmpfs /tmp/homenet); a violation is E_RATE_LIMIT with
// retry_after_s. A v1 call without both keys keeps the v1 behaviour and
// no cooldown. B1: one timer per scope (active / all / groups), and only an
// accepted task starts it (E_BUSY does not).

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

// probeScopeKey is the cooldown timer of a call (B1 carry-over: one timer
// per scope): "groups" when groups is given, else the scope ("active" /
// "all"); "" for a v1 call (no cooldown).
func probeScopeKey(p map[string]string) string {
	if _, g := p["groups"]; g {
		return "groups"
	}
	return p["scope"]
}

// probeCooldownFile is the per-scope stamp file next to the env cache.
func probeCooldownFile(key, envCache string) string {
	return filepath.Join(filepath.Dir(envCache), "probe-cooldown-"+key)
}

// probeCooldown returns the seconds left on the call's scope timer (0 =
// allowed). It only reads: the stamp is written by probeCooldownStamp once
// task.Start has accepted the task, so an E_BUSY (or any refused start)
// never consumes the cooldown. The stamp is a decimal unix time; an
// unreadable or future stamp counts as absent.
func probeCooldown(p map[string]string, envCache string, now time.Time) int {
	key := probeScopeKey(p)
	if key == "" {
		return 0
	}
	if b, err := platform.ReadRegularFile(probeCooldownFile(key, envCache), 32); err == nil {
		if t, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			if d := now.Unix() - t; d >= 0 && d < probeCooldownS {
				return int(probeCooldownS - d)
			}
		}
	}
	return 0
}

// probeCooldownStamp starts the call's scope timer (best effort, 0600).
func probeCooldownStamp(p map[string]string, envCache string, now time.Time) {
	key := probeScopeKey(p)
	if key == "" {
		return
	}
	f := probeCooldownFile(key, envCache)
	if platform.EnsurePrivateDir(filepath.Dir(f)) == nil {
		_ = platform.WritePrivateFile(f, []byte(strconv.FormatInt(now.Unix(), 10)+"\n"))
	}
}
