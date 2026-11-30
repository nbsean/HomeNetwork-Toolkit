//go:build linux

package surface

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// memLineRe masks the live /proc/meminfo numbers, which drift between the
// bash and the Go run; the line shape and the MEM_WARN_MB echo still count.
var memLineRe = regexp.MustCompile(`总量 \d+ MiB / 可用 \d+ MiB`)

// dnsBlockRe (PR-G4 C6, T-C) folds the run of "  nameserver ..." lines that
// doctor copies from the host /etc/resolv.conf right after the
// "[DNS / Fake-IP]" header into one placeholder line: the frozen golden holds
// the recording runner's resolver list, whose length and values differ per
// runner. Every other line is still compared byte for byte; the copied lines
// themselves are pinned against the live host file by assertDoctorNameservers.
var dnsBlockRe = regexp.MustCompile(`(?m)^(\[homenet\] \[DNS / Fake-IP\] [^\n]*\n)(?:  nameserver[^\n]*\n)+`)

func foldDNS(s string) string {
	return dnsBlockRe.ReplaceAllString(s, "${1}  nameserver <HOST_RESOLV_CONF>\n")
}

func doctorSame(t *testing.T, g *bashGolden, env []string, label string) string {
	t.Helper()
	bo, be, bc := bashRun(t, g, env, "doctor")
	gso, gse, gc := goRun(t, g, env, "doctor")
	assertDoctorNameservers(t, gso, label)
	bo, gso = foldDNS(memLineRe.ReplaceAllString(bo, "M")), foldDNS(memLineRe.ReplaceAllString(gso, "M"))
	be, gse = memLineRe.ReplaceAllString(be, "M"), memLineRe.ReplaceAllString(gse, "M")
	if bo != gso || be != gse || bc != gc {
		t.Errorf("%s: doctor differs from bash:\nbash rc=%d out=%q err=%q\ngo   rc=%d out=%q err=%q", label, bc, bo, be, gc, gso, gse)
	}
	return gso + gse
}

// assertDoctorNameservers: the Go DNS section lists exactly the host
// /etc/resolv.conf nameserver lines, in order, each prefixed by two spaces
// (at least one is required, as on every CI runner).
func assertDoctorNameservers(t *testing.T, out, label string) {
	t.Helper()
	raw, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		t.Fatalf("%s: read /etc/resolv.conf: %v", label, err)
	}
	var want []string
	for _, l := range textLines(string(raw)) {
		if nameserverRe.MatchString(l) {
			want = append(want, "  "+l)
		}
	}
	m := regexp.MustCompile(`(?m)^\[homenet\] \[DNS / Fake-IP\] [^\n]*\n((?:  nameserver[^\n]*\n)*)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("%s: DNS section missing", label)
	}
	got := strings.Split(strings.TrimSuffix(m[1], "\n"), "\n")
	if m[1] == "" {
		got = nil
	}
	if len(got) == 0 || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%s: doctor nameserver lines %q, host /etc/resolv.conf %q", label, got, want)
	}
}

func stub(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestCLIDoctorMatchesBash: cmd_doctor (homenet:2764-2884) byte-identical
// to bash over stubbed dmesg/pgrep/nft/iptables: unrendered tree, rendered
// config with wildcard binds + weak secret, nft hits / no hits / unreadable,
// iptables (nft absent from the stub dir and shadowed), landing counts,
// .mrs counting, high-risk symlink and MEM_WARN_MB.
func TestCLIDoctorMatchesBash(t *testing.T) {
	b := newCLIBox(t)
	g := newBashGolden(t, b.root)
	bin := filepath.Join(b.root, "bin")
	os.MkdirAll(bin, 0o700)
	stub(t, bin, "dmesg", "printf 'ok\\nOut of memory: Killed process 1\\noom-killer x\\n'\n")
	stub(t, bin, "pgrep", "exit 1\n")
	stub(t, bin, "nft", "exit 1\n")
	env := append(append([]string{}, b.env...), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "MEM_WARN_MB=999999")
	doctorSame(t, g, env, "empty tree, nft unreadable")

	cfg := filepath.Join(b.cfgDir, "OpenClash-v3.1.2-Final.yaml")
	os.WriteFile(cfg, []byte("mixed-port: 7899\nexternal-controller: 0.0.0.0:9091\nbind-address: \"*\"\nsecret: short\n"+
		"dns:\n  listen: 0.0.0.0:7874\n  enhanced-mode: fake-ip\n"), 0o600)
	os.WriteFile(filepath.Join(b.sec, "landing_nodes.yaml"),
		[]byte("- name: Self-Direct-A\n  support-x25519mlkem768: true\n- name: Self-Relay-B\n- name: Self-Direct-C\n"), 0o600)
	os.WriteFile(filepath.Join(b.rule, "a.mrs"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(b.rule, "empty.mrs"), nil, 0o600)
	os.WriteFile(filepath.Join(b.sec, "high_risk_custom.yaml"), []byte("payload: []\n"), 0o600)
	os.Symlink("../sec_providers/high_risk_custom.yaml", filepath.Join(b.rule, "high_risk_custom.yaml"))
	stub(t, bin, "pgrep", "exit 0\n")
	stub(t, bin, "nft", `cat <<'EOF'
table inet fw4 {
	chain input_wan {
		type filter hook input priority filter; policy drop;
		tcp dport 7899 accept
	}
	chain input {
		policy accept;
		tcp dport 22 accept
		udp dport 9091 ACCEPT
	}
}
EOF
`)
	out := doctorSame(t, g, env, "rendered, nft hits")
	for _, want := range []string{"[OOM] dmesg 检测到 2 条", "[监听边界] external-controller=0.0.0.0:9091 | bind-address=* | dns.listen=0.0.0.0:7874",
		"Direct=2, Relay=1, x25519mlkem768=1", "非空 .mrs 规则集: 1 / 20", "软链正常且非空", "[WARN] 发现放行敏感端口"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	stub(t, bin, "nft", "printf 'table inet fw4 {\\n chain input { policy drop;\\n tcp dport 22 accept\\n }\\n}\\n'\n")
	doctorSame(t, g, env, "nft no hits")

	// iptables branch: the test itself removes nft from PATH (stub deleted,
	// every host PATH dir holding an nft dropped), so it runs on every host,
	// with or without nft, instead of only where the host lacks nft.
	os.Remove(filepath.Join(bin, "nft"))
	stub(t, bin, "iptables", "printf -- '-P INPUT DROP\\n-P FORWARD DROP\\n-A INPUT -p tcp -m tcp --dport 9091 -j ACCEPT\\n-A INPUT -p tcp --dport 22 -j ACCEPT\\n'\n")
	noNFT := append(append([]string{}, b.env...), "PATH="+bin+string(os.PathListSeparator)+pathWithout(os.Getenv("PATH"), "nft"), "MEM_WARN_MB=999999")
	if p := lookIn(noNFT, "nft"); p != "" {
		t.Fatalf("nft still on the iptables-case PATH: %s", p)
	}
	doctorSame(t, g, noNFT, "iptables hits")
	stub(t, bin, "iptables", "exit 4\n")
	doctorSame(t, g, noNFT, "iptables unreadable")
}

// lookIn returns the first PATH entry of env (last PATH= wins) that holds
// name as a non-directory, or "".
func lookIn(env []string, name string) string {
	path := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = v
		}
	}
	for _, d := range filepath.SplitList(path) {
		if st, err := os.Stat(filepath.Join(d, name)); err == nil && !st.IsDir() {
			return filepath.Join(d, name)
		}
	}
	return ""
}

// pathWithout drops every PATH dir that holds name, so a lookup of name
// fails while the rest of the host tools stay reachable.
func pathWithout(path, name string) string {
	var keep []string
	for _, d := range filepath.SplitList(path) {
		if _, err := os.Lstat(filepath.Join(d, name)); err != nil {
			keep = append(keep, d)
		}
	}
	return strings.Join(keep, string(os.PathListSeparator))
}

// TestDoctorFirewallBranchesNoTools covers the fw branches that depend on
// which tools exist, with PATH pointing at stub-only directories.
func TestDoctorFirewallBranchesNoTools(t *testing.T) {
	run := func(path string) (string, string) {
		t.Setenv("PATH", path)
		var o, e bytes.Buffer
		c := &cli{outW: &o, errW: &e}
		doctorFirewall(t.Context(), c, "9090|7890")
		return o.String(), e.String()
	}
	o, e := run(t.TempDir())
	if o != "" || e != "[homenet][WARN] [防火墙] [UNKNOWN] 未检测到 nft / iptables 命令，无法确认 WAN 侧端口 (9090|7890) 暴露状态！\n" {
		t.Fatalf("no tools: out=%q err=%q", o, e)
	}
	d := t.TempDir()
	stub(t, d, "iptables", "printf -- '-P INPUT DROP\\n-A INPUT -p tcp --dport 7890 -j ACCEPT\\n-A X --dport 78901 -j ACCEPT\\n'\n")
	o, e = run(d) // the stub is #!/bin/sh with builtins only
	wantO := "[homenet] [防火墙] 检测到 fw3 / iptables，执行深度只读 WAN 侧端口 (9090|7890) 检测：\n  [policy] -P INPUT DROP\n    -A INPUT -p tcp --dport 7890 -j ACCEPT\n"
	if o != wantO || e != "[homenet][WARN]   [WARN] 发现放行敏感端口 (9090|7890) 的 iptables 规则，请核实未对 WAN 放行：\n" {
		t.Fatalf("iptables: out=%q err=%q", o, e)
	}
}
