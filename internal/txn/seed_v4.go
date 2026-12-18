package txn

import (
	"os"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"regexp"
)

// reHTML spots an HTML error page served instead of a subscription.
var reHTML = regexp.MustCompile(`(?i)<!doctype[[:space:]]+html|<html`)

// Adoption seed validation (adopt.go). LKG also supports base64 and uses
// the running core's node counts instead. A seed must be regular, not an HTML
// error page, one bounded YAML mapping with a proxies sequence holding at
// least one named entry. Nothing is ever logged from the cache body.

// maxSeedBytes caps a cache file (the runtime policy ceiling, 4 MiB).
const maxSeedBytes = policy.MaxRuntimePolicyBytes

func seedID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

// seedNodes validates a provider cache body and returns the named-entry
// count or a reason code.
func seedNodes(b []byte) (int, string) {
	if len(strings.TrimSpace(string(b))) == 0 {
		return 0, "cache_empty"
	}
	head := string(b)
	if len(head) > 4096 {
		head = head[:4096]
	}
	if reHTML.MatchString(head) {
		return 0, "cache_html"
	}
	root, err := policy.ParseBoundedYAML(b, maxSeedBytes, policy.MaxYAMLAliases)
	if err != nil || root.Kind != policy.YMap {
		return 0, "cache_unparsable"
	}
	var px *policy.BoundedNode
	for i, k := range root.Keys {
		if k == "proxies" {
			px = root.Vals[i]
		}
	}
	if px == nil || px.Kind != policy.YSeq {
		return 0, "cache_no_proxies"
	}
	n := 0
	for _, it := range px.Items {
		if it.Kind != policy.YMap {
			continue
		}
		for i, k := range it.Keys {
			if k == "name" && it.Vals[i].Kind == policy.YScalar && strings.TrimSpace(it.Vals[i].Value) != "" {
				n++
				break
			}
		}
	}
	if n == 0 {
		return 0, "cache_zero_nodes"
	}
	return n, ""
}

// readSeed reads a regular (non-symlink) cache file and validates it. fi is
// the fstat of the descriptor that was read, so the times copied to the
// seed belong to these bytes (no second stat by path, no TOCTOU).
func readSeed(path string) ([]byte, os.FileInfo, int, string) {
	b, fi, err := platform.ReadRegularFileInfo(path, maxSeedBytes)
	switch {
	case os.IsNotExist(err):
		return nil, nil, 0, "cache_missing"
	case err == platform.ErrTooLarge:
		return nil, nil, 0, "cache_too_large"
	case err != nil:
		return nil, nil, 0, "cache_unreadable"
	}
	n, why := seedNodes(b)
	return b, fi, n, why
}
