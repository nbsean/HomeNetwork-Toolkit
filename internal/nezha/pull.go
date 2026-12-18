package nezha

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// PullSpec is one read-only pull. Token and URL live only in memory; they
// reach curl through its stdin config and nothing else.
type PullSpec struct {
	listTarget int // nonzero for a node action, zero for full refresh
	Etc        string
	URL        string // panel base URL (https), "/mcp" is appended
	Token      string
	Whitelist  []int
	Tools      []string
	Call       Caller
	Log        func(string)
	Now        func() time.Time
	// Budget caps the whole pull (0 = PullBudget). T-C V2-5.
	Budget time.Duration
}

// PullBudget is the overall time budget of one pull: it ends well before
// the 90 s task deadline, so an exhausted budget is always a settled
// NEZHA_UNKNOWN (reason pull_budget) instead of a timed-out task.
const PullBudget = 78 * time.Second

// Outcome is the result of one pull.
type Outcome struct {
	ResultCode string
	Reason     string
	Warnings   []Warning
	State      State
}

type listItem struct {
	ID     int  `json:"id"`
	Online bool `json:"online"`
}

type fsReadResult struct {
	Content   string `json:"content"`
	Encoding  string `json:"encoding"`
	Size      int    `json:"size"`
	SHA256    string `json:"sha256"`
	Truncated bool   `json:"truncated"`
}

// Endpoint derives <panel>/mcp; ok=false for a URL with query or fragment.
func Endpoint(panel string) (string, bool) {
	if !strings.HasPrefix(panel, "https://") || strings.ContainsAny(panel, "?#") {
		return "", false
	}
	return strings.TrimRight(panel, "/") + "/mcp", true
}

// Pull runs meta.whoami, server.list and one fs.read per whitelisted VPS.
// Every failure keeps the last-known-good cache and makes the VPS unknown:
// nothing is ever marked offline unless the panel itself reports it.
func Pull(ctx context.Context, s PullSpec) Outcome {
	now := s.Now
	if now == nil {
		now = time.Now
	}
	budget := s.Budget
	if budget <= 0 {
		budget = PullBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	prev, cacheErr := LoadState(s.Etc)
	if cacheErr != nil {
		return Outcome{ResultCode: ResultUnknown, Reason: "cache_read"}
	}
	stamp := now().UTC().Format("2006-01-02T15:04:05Z")
	url, ok := Endpoint(s.URL)
	c := &client{call: s.Call, url: url, tok: s.Token, tools: allowedTools(s.Tools)}
	st := State{SchemaVersion: 1, PulledAt: stamp, Warnings: []Warning{}}
	if !ok {
		return finish(s, prev, st, "panel_url")
	}
	if c.tools["meta.whoami"] {
		var w whoami
		if err := c.tool(ctx, "meta.whoami", nil, &w); err != nil {
			if ctx.Err() == context.DeadlineExceeded {
				return finish(s, prev, st, "pull_budget")
			}
			return finish(s, prev, st, "whoami_"+FailClass(err))
		}
		st.Warnings = scopeWarnings(w, s.Whitelist)
	}
	online, listErr := c.serverList(ctx)
	for _, id := range sortedIDs(s.Whitelist) {
		// A node action concerns one server. Do not spend its deadline
		// fetching exports from other servers or mark those exports fresh.
		if s.listTarget != 0 && id != s.listTarget {
			old, _ := prev.Find(id)
			old.VPSID, old.ExportFresh = id, false
			old.Status, old.Reason = inventoryStatus(online, id, listErr)
			st.VPS = append(st.VPS, old)
			continue
		}
		st.VPS = append(st.VPS, c.pullOne(ctx, s, prev, id, online, listErr, stamp))
	}
	if ctx.Err() != nil {
		st.VPS = nil // budget spent: every VPS unknown, LKG metadata kept
		return finish(s, prev, st, "pull_budget")
	}
	return finish(s, prev, st, "")
}

// Inventory describes reachability only. It never refreshes an export or its
// timestamps. Keep the last validated pair private when visibility is lost.
func inventoryStatus(online map[int]bool, id int, listErr string) (string, string) {
	on, listed := online[id]
	switch {
	case listErr != "":
		return StatusUnknown, listErr
	case !listed:
		return StatusUnknown, "not_listed"
	case !on:
		return StatusOffline, ""
	}
	return StatusOnline, ""
}

func (c *client) serverList(ctx context.Context) (map[int]bool, string) {
	if !c.tools["server.list"] {
		return nil, "server_list_disabled"
	}
	var out struct {
		Servers []listItem `json:"servers"`
	}
	if err := c.tool(ctx, "server.list", nil, &out); err != nil {
		return nil, "server_list_" + FailClass(err)
	}
	m := map[int]bool{}
	for _, it := range out.Servers {
		m[it.ID] = it.Online
	}
	return m, ""
}

// pullOne builds the state of one whitelisted VPS.
func (c *client) pullOne(ctx context.Context, s PullSpec, prev State, id int, online map[int]bool, listErr, stamp string) VPS {
	old, _ := prev.Find(id)
	v := VPS{VPSID: id, Status: StatusUnknown, LastPullAt: stamp, LastOKAt: old.LastOKAt, Export: old.Export, Nodes: old.Nodes}
	state, reason := inventoryStatus(online, id, listErr)
	if state != StatusOnline {
		v.Status, v.Reason = state, reason
		if listErr == "" || s.listTarget == id {
			return v // never read an unlisted or offline VPS, or update a target without visibility
		}
	}
	if !c.tools["fs.read"] {
		v.Reason = firstNonEmpty(v.Reason, "fs_read_disabled")
		return v
	}
	var status chan *NodesStatus
	if s.listTarget == id && state == StatusOnline {
		// The inventory and permission checks are complete. Reserve a separate
		// JSON-RPC ID and wait for both validated reads before changing the cache.
		statusClient := *c
		c.next++
		status = make(chan *NodesStatus, 1)
		go func() { status <- statusClient.readStatus(ctx, id) }()
	}
	raw, reason := readRemote(ctx, c.tool, id, ExportPath, MaxExportBytes)
	var nodes *NodesStatus
	if status != nil {
		nodes = <-status
		if nodes == nil || ctx.Err() != nil {
			v.Reason = "node_status_unavailable"
			return v
		}
	}
	// The remote publisher may be between two atomic writes. An explicit
	// mismatch must never clear or replace a previously verified pair.
	match := func(digest string) bool {
		if status == nil {
			nodes = c.readStatus(ctx, id)
		}
		if nodes != nil && nodes.ExportSHA != "" && nodes.ExportSHA != digest {
			v.Reason = "cache_mismatch"
			return false
		}
		return true
	}
	if reason == "fs_read_"+FailNotFound {
		if !match("empty") {
			return v
		}
		// v2.3.1: no export file = no node on this VPS (deploy-node.sh and
		// node-manager.sh delete it with the last node): the cached export
		// goes too, so nothing removed on the VPS stays importable here.
		v.Export, v.ExportFresh, v.LastOKAt = nil, true, stamp
		v.Nodes = nodes
		return markListed(v, state == StatusOnline)
	}
	if reason != "" {
		v.Status, v.Reason = StatusUnknown, firstNonEmpty(v.Reason, reason)
		return v
	}
	e, rej := ParseExport(raw, id)
	if rej != "" {
		v.Reject = rej
		s.logf("vps " + strconv.Itoa(id) + ": export rejected (" + rej + "), cached copy kept")
		return markListed(v, state == StatusOnline)
	}
	if !match(e.SHA256) {
		return v
	}
	meta := exportMeta(e, stamp)
	meta.Digest = e.SHA256
	if old.Export != nil {
		meta.Slot = old.Export.Slot
	}
	if !platform.MatchesPrivateFile(exportPath(s.Etc, id, meta), raw) {
		meta.Slot = 1 + meta.Slot%2
		if err := writeExport(s.Etc, id, meta, raw); err != nil {
			v.Status, v.Reason = StatusUnknown, "cache_write"
			return v
		}
	}
	v.Export, v.ExportFresh, v.LastOKAt = meta, true, stamp
	v.Nodes = nodes // v2.3.0: optional, never fails the pull
	return markListed(v, state == StatusOnline)
}

func markListed(v VPS, on bool) VPS {
	if on {
		v.Status, v.Reason = StatusOnline, ""
	}
	return v
}

// readStatus (v2.3.0) reads and validates the node status file; nil when
// absent or invalid.
func (c *client) readStatus(ctx context.Context, id int) *NodesStatus {
	raw, reason := readRemote(ctx, c.tool, id, StatusPath, maxStatusBytes)
	if reason != "" {
		return nil
	}
	st, ok := ParseStatus(raw, id)
	if !ok {
		return nil
	}
	return &st
}

// checkRead is the size and transport integrity check of one fs.read
// result (pull and, v2.2.0, the discovery read).
func checkRead(r fsReadResult) ([]byte, string) {
	if r.Truncated || r.Size > MaxExportBytes || len(r.Content) > MaxExportBytes {
		return nil, "fs_read_" + RejectTooLarge
	}
	if r.Encoding != "utf8" || r.Size != len(r.Content) || (r.SHA256 != "" && r.SHA256 != platform.SHA256Hex([]byte(r.Content))) {
		return nil, "fs_read_" + RejectTransport
	}
	return []byte(r.Content), ""
}

// finish settles the result code and persists state.json (LKG kept for
// every VPS the pull could not refresh).
func finish(s PullSpec, prev State, st State, reason string) Outcome {
	if reason != "" {
		for _, id := range sortedIDs(s.Whitelist) {
			old, _ := prev.Find(id)
			if s.listTarget == 0 || id == s.listTarget {
				old.LastPullAt = st.PulledAt
			}
			old.VPSID, old.Status, old.Reason, old.ExportFresh, old.Reject = id, StatusUnknown, reason, false, ""
			st.VPS = append(st.VPS, old)
		}
	}
	if st.VPS == nil {
		st.VPS = []VPS{}
	}
	fresh := 0
	for _, v := range st.VPS {
		if v.ExportFresh {
			fresh++
		}
	}
	switch {
	case s.listTarget != 0 && fresh == 1:
		st.ResultCode = ResultOK
	case len(st.VPS) > 0 && fresh == len(st.VPS):
		st.ResultCode = ResultOK
	case fresh > 0:
		st.ResultCode = ResultPartial
	default:
		st.ResultCode = ResultUnknown
	}
	if reason == "" && len(st.VPS) == 0 {
		reason = "empty_whitelist"
	}
	st.Reason = reason
	if err := saveCache(s.Etc, st); err != nil {
		st.VPS = prev.VPS
		for i := range st.VPS {
			st.VPS[i].ExportFresh = false
		}
		st.ResultCode, st.Reason = ResultUnknown, "cache_write"
	} else {
		// Old files are no longer authoritative. An interrupted cleanup is
		// safe: a subsequent refresh reuses the same bounded slots.
		for _, v := range st.VPS {
			if !v.ExportFresh {
				continue
			}
			for slot := uint8(0); slot <= 2; slot++ {
				if v.Export == nil || v.Export.Slot != slot {
					_ = platform.RemoveRegularFile(exportPath(s.Etc, v.VPSID, &ExportMeta{Slot: slot}))
				}
			}
		}
	}
	return Outcome{ResultCode: st.ResultCode, Reason: st.Reason, Warnings: st.Warnings, State: st}
}

func saveCache(etc string, st State) error {
	if err := ensureCache(etc); err != nil {
		return err
	}
	return saveState(etc, st)
}

func writeExport(etc string, id int, meta *ExportMeta, raw []byte) error {
	if err := ensureCache(etc); err != nil {
		return err
	}
	return platform.WritePrivateIfChanged(exportPath(etc, id, meta), raw)
}

func (s PullSpec) logf(line string) {
	if s.Log != nil {
		s.Log(line)
	}
}

func sortedIDs(ids []int) []int {
	out := append([]int(nil), ids...)
	sort.Ints(out)
	return out
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// WarningTokens renders warnings as closed tokens (task reason field).
func WarningTokens(ws []Warning) string {
	var out []string
	for _, w := range ws {
		t := w.Code
		if w.VPSID != 0 {
			t += "@" + strconv.Itoa(w.VPSID)
		}
		out = append(out, t)
	}
	return strings.Join(out, ",")
}
