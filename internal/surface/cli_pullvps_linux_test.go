//go:build linux

package surface

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
)

// redactLines is the I1 view of a bash stream: every line through
// redact.Line. Go output must equal it (ruling C2.9: re-redaction of values
// bash already masked, e.g. uuid=<REDACTED> -> uuid=[REDACTED], is a known
// byte difference; everything else stays identical).
func redactLines(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, l := range strings.SplitAfter(s, "\n") {
		if l == "" {
			continue
		}
		nl := strings.HasSuffix(l, "\n")
		b.WriteString(redact.Line(strings.TrimSuffix(l, "\n")))
		if nl {
			b.WriteString("\n")
		}
	}
	return b.String()
}

var pullUUID = strings.Join([]string{"abcdef01", "2345", "4678", "89ab", "cdef01234567"}, "-")

func pullBox(t *testing.T) (*cliBox, string, string) {
	t.Helper()
	b := newCLIBox(t)
	bin := filepath.Join(b.root, "bin")
	os.MkdirAll(bin, 0o700)
	argv := filepath.Join(b.root, "ssh-argv.log")
	stub(t, bin, "dbclient", `printf '%s\n' "$*" >> "`+argv+`"
case "$*" in *fail-host*) echo 'ssh: connect failed' >&2; exit 255 ;; esac
cat <<EOF
{"server":"203.0.113.88","port":443,"uuid":"`+pullUUID+`","public_key":"`+strings.Repeat("Q", 43)+`","short_id":"aabbccdd","sni":"www.amd.com"}
EOF
`)
	b.env = append(b.env, "SSH_BIN="+filepath.Join(bin, "dbclient"))
	return b, filepath.Join(b.sec, "vps_pull.key"), argv
}

// TestCLIPullVPSMatchesBash: cmd_pull_vps (homenet:3067-3159) vs bash
// (python engine): argument errors, missing key hint, loose key mode,
// ssh failure, dry-run, real update (+ .bak), unknown node; streams equal
// modulo I1 re-redaction, exit codes and secrets.yaml bytes identical.
func TestCLIPullVPSMatchesBash(t *testing.T) {
	b, key, argvLog := pullBox(t)
	g := newBashGolden(t, b.root)
	g.pre = redactLines
	orig := cliTestSecrets()
	cases := []struct {
		name string
		args []string
		key  os.FileMode // 0 = no key file
	}{
		{"no target", []string{"pull-vps"}, 0o600},
		{"no node", []string{"pull-vps", "root@h"}, 0o600},
		{"node missing value", []string{"pull-vps", "root@h", "--node"}, 0o600},
		{"bad port", []string{"pull-vps", "root@h", "--node", "LAX", "-p", "70000"}, 0o600},
		{"zero port", []string{"pull-vps", "root@h", "--node", "LAX", "-p", "00"}, 0o600},
		{"unknown opt", []string{"pull-vps", "root@h", "--node", "LAX", "-x"}, 0o600},
		{"extra pos", []string{"pull-vps", "root@h", "extra", "--node", "LAX"}, 0o600},
		{"missing key", []string{"pull-vps", "root@h", "--node", "LAX"}, 0},
		{"ssh fail", []string{"pull-vps", "root@fail-host", "--node", "LAX"}, 0o600},
		{"dry-run", []string{"--dry-run", "pull-vps", "root@h", "--node", "LAX", "-p", "0022"}, 0o600},
		{"update loose key", []string{"pull-vps", "root@h", "--node", "LAX", "-i", key}, 0o644},
		{"unknown node", []string{"pull-vps", "root@h", "--node", "NOPE"}, 0o600},
	}
	for _, tc := range cases {
		reset := func() {
			os.WriteFile(b.secrets, []byte(orig), 0o600)
			os.Remove(b.secrets + ".bak")
			os.Remove(key)
			if tc.key != 0 {
				os.WriteFile(key, []byte("mock-key\n"), tc.key)
				os.Chmod(key, tc.key)
			}
			os.Remove(argvLog)
		}
		reset()
		bo, be, bc := bashRun(t, g, b.env, tc.args...)
		bs := g.state("secrets "+tc.name, func() string { s, _ := os.ReadFile(b.secrets); return string(s) })
		bArgv := g.state("argv "+tc.name, func() string { s, _ := os.ReadFile(argvLog); return string(s) })
		reset()
		rgso, rgse, gc := cliRun(t, b.env, tc.args...)
		gso, gse := g.norm(rgso), g.norm(rgse)
		gsRaw, _ := os.ReadFile(b.secrets)
		gArgvRaw, _ := os.ReadFile(argvLog)
		gs, gArgv := g.norm(string(gsRaw)), g.norm(string(gArgvRaw))
		if redactLines(bo) != gso || redactLines(be) != gse || bc != gc || bs != gs || bArgv != gArgv {
			t.Errorf("%s differs:\nbash rc=%d out=%q err=%q argv=%q\ngo   rc=%d out=%q err=%q argv=%q\nsecrets equal=%v",
				tc.name, bc, bo, be, bArgv, gc, gso, gse, gArgv, bs == gs)
		}
		if strings.Contains(rgso+rgse, pullUUID) || strings.Contains(string(gArgvRaw), pullUUID) {
			t.Errorf("%s: pulled uuid leaked to output or argv", tc.name)
		}
	}
	reset := func() { os.WriteFile(b.secrets, []byte(orig), 0o600); os.WriteFile(key, []byte("k\n"), 0o600) }
	reset()
	if _, _, c := cliRun(t, b.env, "pull-vps", "root@h", "--node", "LAX"); c != 0 {
		t.Fatalf("update rc=%d", c)
	}
	s, _ := os.ReadFile(b.secrets)
	if st, _ := os.Stat(b.secrets); st.Mode().Perm() != 0o600 || !strings.Contains(string(s), `short_id: "aabbccdd"`) {
		t.Fatalf("secrets not updated 0600: %v\n%s", st.Mode().Perm(), s)
	}
}

// TestPullVPSOutputTokensSurviveRedaction pins that the I1 wrapper never
// rewrites the frozen prefixes on the pull-vps lines it re-redacts.
func TestPullVPSOutputTokensSurviveRedaction(t *testing.T) {
	b, key, _ := pullBox(t)
	os.WriteFile(key, []byte("k\n"), 0o600)
	o, _, c := cliRun(t, b.env, "--dry-run", "pull-vps", "root@h", "--node", "LAX")
	want := "[dry-run] 校验通过，计划原地更新节点 LAX（server=203.0.113.88, port=443, sni=www.amd.com, uuid=[REDACTED], public_key=[REDACTED], short_id=[REDACTED]\n" // R4 value class also absorbs the trailing full-width paren
	if c != 0 || !strings.HasPrefix(o, "[homenet] === [pull-vps]") || !strings.HasSuffix(o, want) {
		t.Fatalf("rc=%d out=%q", c, o)
	}
}
