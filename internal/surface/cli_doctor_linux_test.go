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

func doctorRun(t *testing.T, env []string, label string) string {
	t.Helper()
	o, e, c := cliRun(t, env, "doctor")
	if c != 0 {
		t.Fatalf("%s: doctor rc=%d\n%s%s", label, c, o, e)
	}
	assertDoctorNameservers(t, o, label)
	return o + e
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
	// Independent reference for the original POSIX whitespace policy.
	nameserverRe := regexp.MustCompile("^[[:space:]]*nameserver")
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

// TestCLIDoctor: doctor over stubbed dmesg/pgrep/nft/iptables: an empty
// tree, the live HomeNet-v4.yaml with wildcard binds and a weak secret,
// nft hits / no hits / unreadable, iptables (nft absent), .mrs counting
// and MEM_WARN_MB. Always exit 0.
func TestCLIDoctor(t *testing.T) {
	b := newCLIBox(t)
	bin := filepath.Join(b.root, "bin")
	os.MkdirAll(bin, 0o700)
	stub(t, bin, "dmesg", "printf 'ok\\nOut of memory: Killed process 1\\noom-killer x\\n'\n")
	stub(t, bin, "pgrep", "exit 1\n")
	stub(t, bin, "nft", "exit 1\n")
	env := append(append([]string{}, b.env...), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "MEM_WARN_MB=999999")
	out := doctorRun(t, env, "empty tree, nft unreadable")
	for _, want := range []string{"[OOM] dmesg 检测到 2 条", "[UNKNOWN] 无法读取 nftables 规则集", "未找到所选配置", "尚未由 HomeNet 管理", "可用内存偏低"} {
		if !strings.Contains(out, want) {
			t.Errorf("empty tree: missing %q in:\n%s", want, out)
		}
	}

	cfg := filepath.Join(b.cfgDir, "HomeNet-v4.yaml")
	os.WriteFile(cfg, []byte("mixed-port: 7899\nexternal-controller: 0.0.0.0:9091\nbind-address: \"*\"\nsecret: short\n"+
		"dns:\n  listen: 0.0.0.0:7874\n  enhanced-mode: fake-ip\n"), 0o600)
	os.WriteFile(filepath.Join(b.rule, "a.mrs"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(b.rule, "empty.mrs"), nil, 0o600)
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
	out = doctorRun(t, env, "rendered, nft hits")
	for _, want := range []string{"[监听边界] external-controller=0.0.0.0:9091 | bind-address=*", "管理 API 绑定了通配地址",
		"控制面板 secret 未设置或长度不足 16 位", "所选配置已启用 Fake-IP 模式", "非空 .mrs 规则集: 1", "[WARN] 发现放行敏感端口", "代理内核运行中"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	stub(t, bin, "nft", "printf 'table inet fw4 {\\n chain input { policy drop;\\n tcp dport 22 accept\\n }\\n}\\n'\n")
	if out := doctorRun(t, env, "nft no hits"); !strings.Contains(out, "nftables 未匹配到显式放行规则") {
		t.Errorf("nft no hits:\n%s", out)
	}

	// iptables branch: nft removed from PATH (stub deleted, every host PATH
	// dir holding an nft dropped).
	os.Remove(filepath.Join(bin, "nft"))
	stub(t, bin, "iptables", "printf -- '-P INPUT DROP\\n-P FORWARD DROP\\n-A INPUT -p tcp -m tcp --dport 9091 -j ACCEPT\\n-A INPUT -p tcp --dport 22 -j ACCEPT\\n'\n")
	noNFT := append(append([]string{}, b.env...), "PATH="+bin+string(os.PathListSeparator)+pathWithout(os.Getenv("PATH"), "nft"), "MEM_WARN_MB=999999")
	if p := lookIn(noNFT, "nft"); p != "" {
		t.Fatalf("nft still on the iptables-case PATH: %s", p)
	}
	if out := doctorRun(t, noNFT, "iptables hits"); !strings.Contains(out, "发现放行敏感端口 (") || !strings.Contains(out, "iptables 规则") {
		t.Errorf("iptables hits:\n%s", out)
	}
	stub(t, bin, "iptables", "exit 4\n")
	if out := doctorRun(t, noNFT, "iptables unreadable"); !strings.Contains(out, "无法读取 iptables 规则集") {
		t.Errorf("iptables unreadable:\n%s", out)
	}
}

func TestDoctorLoadedConfig(t *testing.T) {
	b := newCLIBox(t)
	proc := filepath.Join(b.root, "proc")
	if err := os.MkdirAll(filepath.Join(proc, "123"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	src := filepath.Join(b.cfgDir, "HomeNet-v4.yaml")
	copyPath := filepath.Join(b.oc, "HomeNet-v4.yaml")
	write(src, "external-controller: 127.0.0.1:9090\nmixed-port: 7890\n")
	write(copyPath, "external-controller: 0.0.0.0:9117\nsecret: DO_NOT_PRINT_123456\nmixed-port: 7891\ndns:\n  enhanced-mode: fake-ip\n")
	stub(t, b.root, "uci", "echo openclash.config.config_path="+src+"\n")
	stub(t, b.root, "nft", "echo 'tcp dport 9117 accept'\n")
	env := append(b.env, "PATH="+b.root+":"+os.Getenv("PATH"), "HOMENET_PROC_DIR="+proc)
	check := func(path, source string, copyActive bool) {
		t.Helper()
		write(filepath.Join(proc, "123/cmdline"), filepath.Join(b.oc, "clash")+"\x00-f\x00"+path+"\x00")
		o, e, rc := cliRun(t, env, "doctor", "--offline")
		out := o + e
		if rc != 0 || !strings.Contains(out, source) || strings.Contains(out, "DO_NOT_PRINT") ||
			strings.Contains(out, "控制面板 secret 未设置") == copyActive {
			t.Fatalf("unexpected source or secret check for %s", source)
		}
		for _, s := range []string{"管理 API 绑定了通配地址", "所选配置已启用 Fake-IP", "发现放行敏感端口", "9117"} {
			if strings.Contains(out, s) != copyActive {
				t.Errorf("source %s, wrong result for %q", source, s)
			}
		}
	}
	check(copyPath, "OpenClash 运行副本", true)
	check(src, "内核直接加载", false)
	check(copyPath+".old", "仅检查 HomeNet 生成配置", false)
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
		doctorFirewall(t.Context(), c, "9090|7890", 9090)
		return o.String(), e.String()
	}
	o, e := run(t.TempDir())
	if o != "" || e != "[homenet][WARN] [防火墙] [UNKNOWN] 未检测到 nft / iptables 命令，无法确认 WAN 侧端口 (9090|7890) 暴露状态！\n" {
		t.Fatalf("no tools: out=%q err=%q", o, e)
	}
	d := t.TempDir()
	stub(t, d, "iptables", "printf -- '-P INPUT DROP\\n-A INPUT -p tcp --dport 7890 -j ACCEPT\\n-A X --dport 78901 -j ACCEPT\\n'\n")
	o, e = run(d) // the stub is #!/bin/sh with builtins only
	if !strings.Contains(o, "-P INPUT DROP") || strings.Contains(o, "-A INPUT") || !strings.Contains(e, "WAN 链 0，LAN 链 0，其他 1") || !strings.Contains(o, "ip6tables 不可用") {
		t.Fatalf("iptables: out=%q err=%q", o, e)
	}
}

func TestDoctorListenEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tcp")
	if listenScope(path, 9090) != "未知" {
		t.Fatal("unreadable")
	}
	for _, tc := range []struct{ row, want string }{
		{"0: 00000000:2382 x 01", "未见监听"}, {"1: 0100007F:2382 x 0A", "回环"},
		{"1: 00000000000000000000000000000000:2382 x 0A", "通配"},
		{"1: 0200000A:2382 x 0A", "指定地址"},
	} {
		if e := os.WriteFile(path, []byte(tc.row), 0600); e != nil {
			t.Fatal(e)
		}
		if got := listenScope(path, 9090); got != tc.want {
			t.Fatal(got, tc)
		}
	}
	for _, nft := range []bool{true, false} {
		lines := []string{"-A zone_lan_input --dport 9090 -j ACCEPT", "-A zone_wan_input --dport 90901 -j ACCEPT", "-A zone_wan_input --dports 22,7880:7900 -j ACCEPT", `-A zone_wan_input --comment "dport 9090" -j ACCEPT`, "-A zone_wan_input ! --dport 9090 -j ACCEPT", "-A custom --dport 9090 -s PRIVATE_COMMENT -j ACCEPT"}
		if nft {
			lines = []string{"chain input_lan {", "tcp dport 9090 accept", "}", "chain input_wan {", "tcp dport 90901 accept", "tcp dport { 22, 7880-7900 } accept", `tcp dport 22 accept comment "dport 9090"`, "}", "tcp dport 9090 accept comment PRIVATE_COMMENT"}
		}
		var b bytes.Buffer
		firewallEvidence(&cli{outW: &b, errW: &b}, "test", lines, "9090|7890", nft, 9090)
		if !strings.Contains(b.String(), "WAN 链 1，LAN 链 1，其他 1") || !strings.Contains(b.String(), "WAN 0 · LAN 1 · Tailscale 0 · 其他 1") || strings.Contains(b.String(), "PRIVATE_COMMENT") {
			t.Fatal(b.String())
		}
	}
}

func TestSocketTableDoesNotSuggestOccupiedPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "table")
	if listenScope(path, 24443) != "未知" {
		t.Fatal("missing table must stay unknown")
	}
	rows := "0: 00000000:5F7B 00000000:0000 01\n1: 0100007F:5F7C 00000000:0000 0A\n"
	if err := os.WriteFile(path, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	used := map[int]bool{}
	if _, err := socketTable(path, 0, used); err != nil || !used[24443] || !used[24444] || len(used) != 2 {
		t.Fatalf("used=%v err=%v", used, err)
	}
	if listenScope(path, 24443) != "未见监听" || listenScope(path, 24444) != "回环" {
		t.Fatal("only TCP LISTEN rows count for doctor")
	}
}

func TestControllerScopeSeparateFromProxy(t *testing.T) {
	for _, nft := range []bool{true, false} {
		lines := []string{"-A zone_wan_input -p tcp --dport 7890 -j ACCEPT", "-A zone_tailscale_input -p tcp --dports 7890,9080:9100 -j ACCEPT", "-A zone_wan_input -p udp --dport 9090 -j ACCEPT"}
		if nft {
			lines = []string{"chain input_wan {", "tcp dport 7890 accept", "udp dport 9090 accept", "}", "chain input_tailscale {", "tcp dport { 7890, 9080-9100 } accept", "}"}
		}
		var b bytes.Buffer
		firewallEvidence(&cli{outW: &b, errW: &b}, "test", lines, "7890|9090", nft, 9090)
		if !strings.Contains(b.String(), "WAN 0 · LAN 0 · Tailscale 1 · 其他 0") {
			t.Fatal(b.String())
		}
	}
}
