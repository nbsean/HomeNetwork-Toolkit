package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const ssOut = `Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    127.0.0.1:9090     0.0.0.0:*     users:(("clash",pid=5555,fd=7))
tcp   LISTEN 0      128    *:7890             *:*           users:(("clash",pid=5555,fd=8))
udp   UNCONN 0      0      0.0.0.0:7890       0.0.0.0:*     users:(("clash",pid=5555,fd=9))
tcp   LISTEN 0      128    127.0.0.1:9999     0.0.0.0:*     users:(("other",pid=55551,fd=3))`

const netstatOut = `Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name
tcp        0      0 :::9090          :::*            LISTEN      5555/clash
tcp        0      0 0.0.0.0:7890     0.0.0.0:*       LISTEN      5555/clash`

func TestListenerCheckSS(t *testing.T) {
	if got := listenerCheck("ss", "5555", "127.0.0.1", "9090", "127.0.0.1", "7890", ssOut, "0"); got != "OK" {
		t.Fatalf("ss ok: %q", got)
	}
	// pid=55551 must not be matched by pid=5555
	if got := listenerCheck("ss", "5555", "127.0.0.1", "9999", "127.0.0.1", "7890", ssOut, "0"); got != "MISSING:controller(127.0.0.1:9999)" {
		t.Fatalf("ss prefix pid: %q", got)
	}
	// UDP socket never counts
	udpOnly := "udp UNCONN 0 0 0.0.0.0:7890 0.0.0.0:* users:((\"c\",pid=5555,fd=9))"
	if got := listenerCheck("ss", "5555", "127.0.0.1", "9090", "127.0.0.1", "7890", udpOnly, "0"); got != "MISSING:controller(127.0.0.1:9090),mixed(127.0.0.1:7890)" {
		t.Fatalf("udp: %q", got)
	}
	if got := listenerCheck("ss", "5555", "127.0.0.1", "9090", "127.0.0.1", "7890", "tcp LISTEN 0 1 *:1 *:*", "0"); got != "NO_PID_VIS" {
		t.Fatalf("no pid: %q", got)
	}
}

func TestListenerCheckNetstatBindV6Only(t *testing.T) {
	// "::" covers IPv4 only when bindv6only == 0.
	if got := listenerCheck("netstat", "5555", "127.0.0.1", "9090", "127.0.0.1", "7890", netstatOut, "0"); got != "OK" {
		t.Fatalf("v6only=0: %q", got)
	}
	if got := listenerCheck("netstat", "5555", "127.0.0.1", "9090", "127.0.0.1", "7890", netstatOut, "1"); got != "MISSING:controller(127.0.0.1:9090)" {
		t.Fatalf("v6only=1: %q", got)
	}
	if got := listenerCheck("netstat", "5555", "[::1]", "9090", "[::1]", "7890", netstatOut, "1"); got != "MISSING:mixed([::1]:7890)" {
		t.Fatalf("v6 target on 0.0.0.0: %q", got)
	}
	mapped := "tcp 0 0 ::ffff:127.0.0.1:9090 :::* LISTEN 5555/clash\ntcp 0 0 127.0.0.1:7890 0.0.0.0:* LISTEN 5555/clash"
	if got := listenerCheck("netstat", "5555", "127.0.0.1", "9090", "127.0.0.1", "7890", mapped, "1"); got != "OK" {
		t.Fatalf("v4-mapped: %q", got)
	}
}

func TestCheckCoreListenersMessages(t *testing.T) {
	fr := &fakeRunner{h: map[string]func([]string, string) (string, int){
		"ss": func([]string, string) (string, int) {
			return "tcp LISTEN 0 1 127.0.0.1:9090 0.0.0.0:* users:((\"c\",pid=5555,fd=1))\n", 0
		},
	}}
	sink := &logSink{}
	v6 := filepath.Join(t.TempDir(), "bindv6only")
	os.WriteFile(v6, []byte("0\n"), 0o644)
	p := ProbeEnv{Run: fr, Log: sink.log, Warn: sink.warn, BindV6OnlyPath: v6,
		Look: func(n string) string {
			if n == "ss" {
				return "/usr/sbin/ss"
			}
			return ""
		}}
	ctx := context.Background()
	if p.CheckCoreListeners(ctx, "5555", "127.0.0.1", "9090", "127.0.0.1", "7890") {
		t.Fatal("mixed missing must fail")
	}
	want := "[homenet][WARN] FAIL listener-ownership: ss 确认核心 pid=5555 未匹配监听所需协议/地址/端口 (mixed(127.0.0.1:7890))"
	if !sink.has(want) {
		t.Fatalf("got %v", sink.lines)
	}
	if fr.calls[0].args[0] != "-tulnp" {
		t.Fatal("ss -tulnp")
	}
	if !p.CheckCoreListeners(ctx, "mock", "x", "1", "x", "1") {
		t.Fatal("non-numeric pid passes")
	}
	p.Look = func(string) string { return "" }
	if !p.CheckCoreListeners(ctx, "5555", "127.0.0.1", "9090", "127.0.0.1", "7890") ||
		!sink.has("[homenet] [probe] ss/netstat 不可用，凭已确认核心身份(pid=5555) + 活动配置 + 认证协议探测验收") {
		t.Fatalf("no tool: %v", sink.lines)
	}
	p.Look = func(n string) string { return "/bin/" + n }
	fr.h["ss"] = func([]string, string) (string, int) { return "", 1 }
	if !p.CheckCoreListeners(ctx, "5555", "a", "1", "a", "1") ||
		!sink.has("[homenet] [probe] ss 返回为空或权限受限，凭已确认核心身份(pid=5555) + 活动配置 + 认证协议探测验收") {
		t.Fatalf("empty: %v", sink.lines)
	}
}

func TestListenerControllerText(t *testing.T) {
	got := listenerCheck("ss", "1", "[::1]", "9090", "127.0.0.1", "7890", "tcp LISTEN 0 1 *:80 *:* users:((\"c\",pid=1,fd=1))", "0")
	if !strings.HasPrefix(got, "MISSING:controller([::1]:9090),mixed(127.0.0.1:7890)") {
		t.Fatalf("%q", got)
	}
}
