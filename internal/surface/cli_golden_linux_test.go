//go:build linux

package surface

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// bashGolden is the frozen bash reference CLI (PR-G4, ruling C4-a.5 / D3).
// The parity tests used to run bash `homenet` next to Go on every CI run;
// G4 removes bash, so each bash invocation (stdout, stderr, exit code and
// any derived tree state) is frozen under testdata/bash-golden/<Test>.json.
//
// Replay (default): the frozen entry is returned; a missing or mismatched
// file is a hard failure, never a skip. Record (HOMENET_BASH_GOLDEN_RECORD=1,
// only while bash still exists): bash runs live, the result is normalised
// and written back. Run-specific values (temp dirs, the repo root,
// generation / snapshot ids, timestamps, UUIDs) are replaced by placeholders
// on both sides before comparing, so the frozen bytes are host independent.
type goldenEntry struct {
	Key   string `json:"key"`
	Out   string `json:"out"`
	Err   string `json:"err"`
	Code  int    `json:"code"`
	State string `json:"state,omitempty"`
}

type bashGolden struct {
	t       *testing.T
	path    string
	record  bool
	entries []goldenEntry
	next    int
	repl    [][2]string
	// pre, when set, is applied to live bash streams before masking (e.g.
	// the I1 view, so no raw credential ever reaches a frozen file).
	pre func(string) string
}

var goldenMasks = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(`gen-[0-9]{8}-[0-9]{6}-[0-9]+-[0-9a-f]{8}`), "@@GEN@@"},
	{regexp.MustCompile(`openclash-backup-[0-9]{8}-[0-9]{6}-[0-9]+-[0-9a-fA-F]{8}`), "@@SNAP@@"},
	{regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:?[0-9]{2})?`), "@@TS@@"},
	{regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`), "@@UUID@@"},
}

func goldenRecording() bool { return os.Getenv("HOMENET_BASH_GOLDEN_RECORD") == "1" }

// newBashGolden opens the frozen file of the running test; paths are the
// run-specific directories to mask (longest first).
func newBashGolden(t *testing.T, paths ...string) *bashGolden {
	t.Helper()
	g := &bashGolden{t: t, record: goldenRecording(),
		path: filepath.Join("testdata", "bash-golden", strings.ReplaceAll(t.Name(), "/", "_")+".json")}
	repo, _ := filepath.Abs(filepath.Join("..", ".."))
	g.repl = append(g.repl, [2]string{repo, "@@REPO@@"})
	for i, p := range paths {
		g.repl = append(g.repl, [2]string{p, fmt.Sprintf("@@P%d@@", i)})
	}
	sort.SliceStable(g.repl, func(i, j int) bool { return len(g.repl[i][0]) > len(g.repl[j][0]) })
	if g.record {
		for _, bin := range []string{"bash", "python3"} {
			if _, err := exec.LookPath(bin); err != nil {
				t.Fatalf("recording the bash golden needs %s", bin)
			}
		}
		t.Cleanup(g.save)
		return g
	}
	raw, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatalf("frozen bash golden %s missing: %v", g.path, err)
	}
	if err := json.Unmarshal(raw, &g.entries); err != nil {
		t.Fatalf("frozen bash golden %s: %v", g.path, err)
	}
	t.Cleanup(func() {
		if !t.Failed() && g.next != len(g.entries) {
			t.Errorf("%s: %d frozen entries, %d replayed", g.path, len(g.entries), g.next)
		}
	})
	return g
}

// norm applies the placeholder masks to one stream or state dump.
func (g *bashGolden) norm(s string) string {
	for _, r := range g.repl {
		if r[0] != "" {
			s = strings.ReplaceAll(s, r[0], r[1])
		}
	}
	for _, m := range goldenMasks {
		s = m.re.ReplaceAllString(s, m.to)
	}
	return s
}

func (g *bashGolden) take(key string) goldenEntry {
	g.t.Helper()
	k := fmt.Sprintf("%03d %s", g.next, g.norm(key))
	if g.next >= len(g.entries) || g.entries[g.next].Key != k {
		g.t.Fatalf("%s: frozen entry %q not found at position %d", g.path, k, g.next)
	}
	e := g.entries[g.next]
	g.next++
	return e
}

func (g *bashGolden) put(key string, e goldenEntry) {
	e.Key = fmt.Sprintf("%03d %s", len(g.entries), g.norm(key))
	g.entries = append(g.entries, e)
}

// run returns the normalised bash result of one invocation.
func (g *bashGolden) run(key string, live func() (string, string, int)) (string, string, int) {
	g.t.Helper()
	if !g.record {
		e := g.take(key)
		return e.Out, e.Err, e.Code
	}
	o, e, c := live()
	if g.pre != nil {
		o, e = g.pre(o), g.pre(e)
	}
	ent := goldenEntry{Out: g.norm(o), Err: g.norm(e), Code: c}
	g.put(key, ent)
	return ent.Out, ent.Err, ent.Code
}

// state returns a normalised bash-side state dump (tree, file bytes, argv).
func (g *bashGolden) state(key string, live func() string) string {
	g.t.Helper()
	if !g.record {
		return g.take(key).State
	}
	s := g.norm(live())
	g.put(key, goldenEntry{State: s})
	return s
}

func (g *bashGolden) save() {
	if g.t.Failed() {
		return
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(g.entries); err != nil {
		g.t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(g.path), 0o755); err != nil {
		g.t.Fatal(err)
	}
	if err := os.WriteFile(g.path, buf.Bytes(), 0o644); err != nil {
		g.t.Fatal(err)
	}
}
