// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// The outbound path terminates on loopback. Use a real CONNECT response,
// then fail the TLS handshake without ever resolving a public name.
func TestServiceHandshake(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	for _, code := range []int{200, 403} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			ln, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer ln.Close()
			idx := compiler.ReviewIndex{Pools: map[string]string{"landing": "p"}, Nodes: map[string]string{"private-node": "n"}, Members: map[string][]string{"p": {"n"}}}
			body := []byte(`{"proxies":{"landing":{"type":"Fallback","now":"private-node","all":["private-node"],"alive":true},"private-node":{"alive":true}}}`)
			if !runtime.ReviewHealth(idx, body)["pool_health"].(map[string]bool)["p"] {
				t.Fatal("pool not healthy")
			}
			ready := make(chan []byte, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				reader := bufio.NewReader(c)
				line, _ := reader.ReadString('\n')
				if !strings.HasPrefix(line, "CONNECT api.telegram.org:443 ") {
					return
				}
				for {
					x, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					if x == "\r\n" {
						break
					}
				}
				fmt.Fprintf(c, "HTTP/1.1 %d response\r\n\r\n", code)
				if code != 200 {
					return
				}
				buf := make([]byte, 4096)
				if _, err := reader.Read(buf); err != nil {
					return
				}
				ready <- []byte(fmt.Sprintf(`{"connections":[{"metadata":{"host":"api.telegram.org","network":"tcp","sourceIP":"127.0.0.1","sourcePort":"%d"},"start":%q,"chains":["private-node","landing"]}]}`, c.RemoteAddr().(*net.TCPAddr).Port, time.Now().UTC().Format(time.RFC3339Nano)))
				time.Sleep(240 * time.Millisecond)
				c.Write([]byte{21, 3, 3, 0, 2, 2, 40})
			}()
			sample := func() []byte {
				select {
				case b := <-ready:
					return b
				case <-time.After(time.Second):
					return nil
				}
			}
			ep := policy.Endpoints{MixedConnectHost: "127.0.0.1", MixedPort: ln.Addr().(*net.TCPAddr).Port}
			r := serviceRequest(context.Background(), ep, "telegram", sample, &idx)
			data, _ := json.Marshal(r)
			if r["http"] != 0 || r["connect"] != code || strings.Contains(string(data), "private") || strings.Contains(string(data), "127.0.") || strings.Contains(string(data), "telegram") {
				t.Fatal("unexpected diagnostic fields", r)
			}
			if code == 200 && r["phase"] != "tls" || code == 403 && r["phase"] != "proxy" {
				t.Fatal("failure stage", r)
			}
			t.Log("pool online", string(data))
		})
	}
}
func TestServiceAllowlist(t *testing.T) {
	for _, key := range []string{"unknown", "https://example.org", "telegram/", "localhost", "connectivity?test", "youtube\n"} {
		if serviceTarget(key) != "" {
			t.Fatal("accepted foreign target")
		}
	}
}
