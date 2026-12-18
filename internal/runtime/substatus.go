// SPDX-License-Identifier: GPL-3.0-or-later

package runtime

import (
	"encoding/json"
	"hash/maphash"
	"regexp"
	"sort"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
)

// v2.1.3 subscription status: what the running core reports for every
// upstream subscription provider (sub_<id>) on GET /providers/proxies.
// Counts, times and the provider's own subscription header numbers only:
// never a node name, a server address or a URL.

// SubStatus is one sub_<id> provider.
type SubStatus struct {
	Regions   map[string][2]int `json:"regions,omitempty"` // online, total; absent for incomplete data
	ID        string            `json:"id"`                // the intent airport id (provider name without "sub_")
	Nodes     int               `json:"nodes"`             // proxies in the provider
	Alive     int               `json:"alive"`             // proxies whose last health check succeeded
	Unknown   int               `json:"unknown,omitempty"` // absent or malformed health, not an offline result
	UpdatedAt string            `json:"updated_at"`        // RFC 3339 (core clock), "" when never fetched
	Upload    int64             `json:"upload"`            // bytes; -1 = not reported
	Download  int64             `json:"download"`
	Total     int64             `json:"total"`
	Expire    int64             `json:"expire"` // unix seconds; 0 = no expiry, -1 = not reported
}

// ParseSubStatus reads the /providers/proxies body. ok is false when the
// body is not the expected JSON object.
func ParseSubStatus(body string) ([]SubStatus, bool) {
	return parseSubs(body, "", nil, nil)
}

// RegionalStatus is the read-only view. Missing lists never become zero counts.
// Cache writes and single-provider refreshes still require a complete snapshot.
func RegionalStatus(body string) (rows []SubStatus, incomplete []string, ok bool) {
	rows, ok = parseSubs(body, "", nil, &incomplete)
	sort.Strings(incomplete)
	return rows, incomplete, ok && (len(rows) != 0 || len(incomplete) == 0)
}

var membershipSeed = maphash.MakeSeed()

// SubMembership contains only ephemeral digests, never provider payloads.
type SubMembership struct {
	counts  map[uint64]int
	present bool
}

// Present distinguishes a present provider from a trustworthy list. A bad
// old list may still be refreshed once, but cannot prove a change or retention.
func (m SubMembership) Present() bool { return m.present }

func SubSnapshot(body, sub string) (*SubStatus, SubMembership) {
	var members SubMembership
	list, ok := parseSubs(body, sub, &members, nil)
	if !ok || len(list) != 1 {
		return nil, members
	}
	return &list[0], members
}
func (m SubMembership) Changes(next SubMembership) (added, removed int, ok bool) {
	if m.counts == nil || next.counts == nil {
		return 0, 0, false
	}
	for k, n := range m.counts {
		removed += max(0, n-next.counts[k])
	}
	for k, n := range next.counts {
		added += max(0, n-m.counts[k])
	}
	return added, removed, true
}
func parseSubs(body, sub string, members *SubMembership, incomplete *[]string) ([]SubStatus, bool) {
	root, ok := decodeJSONObject(body)
	if !ok {
		return nil, false
	}
	provs, ok := root["providers"].(map[string]any)
	if !ok {
		return nil, false
	}
	out := []SubStatus{}
	var filters map[string]*regexp.Regexp
	if incomplete != nil {
		filters = compiler.RegionFilters()
	}
	for k, v := range provs {
		if !strings.HasPrefix(k, "sub_") || members != nil && k != "sub_"+sub {
			continue
		}
		m, _ := v.(map[string]any)
		s := SubStatus{ID: strings.TrimPrefix(k, "sub_"), Upload: -1, Download: -1, Total: -1, Expire: -1}
		if incomplete != nil && !intent.ValidID(s.ID) {
			continue // unrelated provider, never expose a raw controller name
		}
		ps, listed := m["proxies"].([]any)
		if members != nil && listed {
			members.present = true
			members.counts = map[uint64]int{}
		}
		s.Nodes = len(ps)
		complete := listed && len(ps) <= 20000
		if incomplete != nil && complete {
			s.Regions = map[string][2]int{}
			for code := range filters {
				s.Regions[code] = [2]int{}
			}
		}
		for _, p := range ps {
			pm, _ := p.(map[string]any)
			name, _ := pm["name"].(string)
			if !complete || len(name) > 1024 || strings.TrimSpace(name) == "" {
				complete = false
				break
			}
			if members != nil {
				members.counts[maphash.String(membershipSeed, name)]++
			}
			a, hasAlive := pm["alive"].(bool)
			if !hasAlive {
				s.Unknown++
			}
			if s.Regions != nil {
				if !hasAlive {
					s.Regions = nil
				} else {
					for code, pattern := range filters {
						if pattern.MatchString(name) {
							c := s.Regions[code]
							if a {
								c[0]++
							}
							c[1]++
							s.Regions[code] = c
						}
					}
				}
			}
			if a {
				s.Alive++
			}
		}
		if !complete {
			if incomplete != nil {
				*incomplete = append(*incomplete, s.ID)
				continue
			}
			if members != nil {
				members.counts = nil
			}
			return nil, false // never authorize a backup on partial evidence
		}
		if u, _ := m["updatedAt"].(string); u != "" && !strings.HasPrefix(u, "0001-") {
			s.UpdatedAt = u
		}
		if si, _ := m["subscriptionInfo"].(map[string]any); si != nil {
			s.Upload, s.Download, s.Total, s.Expire = num(si["Upload"]), num(si["Download"]), num(si["Total"]), num(si["Expire"])
		}
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, true
}

// SubNodeCounts (v2.4.0) is provider name (sub_<id>) -> node count from a
// /providers/proxies body; nil when the body is not the expected object.
func SubNodeCounts(body string) map[string]int {
	subs, ok := ParseSubStatus(body)
	if !ok {
		return nil
	}
	m := map[string]int{}
	for _, s := range subs {
		m["sub_"+s.ID] = s.Nodes
	}
	return m
}

// num reads a json.Number (decodeJSONObject uses UseNumber); -1 = absent or invalid.
func num(x any) int64 {
	n, ok := x.(json.Number)
	if !ok {
		return -1
	}
	v, err := n.Int64()
	if err != nil {
		f, ferr := n.Float64()
		if ferr != nil {
			return -1
		}
		v = int64(f)
	}
	if v < 0 {
		return -1
	}
	return v
}
