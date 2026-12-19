// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux

package surface

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

type accessFake struct {
	t                 *testing.T
	host              accessHost
	fault             string
	downloads, writes int
	path              string
}

func (f *accessFake) Run(_ context.Context, name string, args []string, _ []byte) ([]byte, []byte, int, error) {
	f.t.Helper()
	cmd := name + " " + strings.Join(args, " ")
	var out string
	switch {
	case cmd == "opkg status homenet" || cmd == "opkg status tailscale" || cmd == "opkg status homenet-access":
		if f.fault == "tailscale" && args[1] == "tailscale" {
			break
		}
		out = "Package: " + args[1] + "\nStatus: install user installed\nVersion: 4.13.1-1\nArchitecture: x86_64\n"
	case cmd == "opkg list-installed homenet-access", cmd == "tailscale version":
	case name == "curl":
		f.downloads++
		if args[0] != "-q" || args[len(args)-1] != "https://github.com/nbsean/HomeNetwork-Toolkit/releases/download/v4.13.1/homenet-access_4.13.1-1_x86_64.ipk" ||
			!strings.Contains(cmd, "--proto =https --proto-redir =https") || !strings.Contains(cmd, "--max-filesize 4") {
			f.t.Fatal("curl arguments")
		}
		f.path = args[len(args)-2]
		data := "good"
		if f.fault == "download" {
			return nil, []byte("sensitive stderr"), 1, nil
		}
		if f.fault == "checksum" {
			data = "evil"
		}
		if err := os.WriteFile(f.path, []byte(data), 0600); err != nil {
			f.t.Fatal(err)
		}
	case cmd == "opkg --noaction install "+f.path:
		if f.fault == "preflight" {
			return nil, nil, 1, nil
		}
		if f.fault == "swap" {
			os.WriteFile(f.path, []byte("swap"), 0600)
		}
		if f.fault == "pending" {
			os.WriteFile(filepath.Join(f.host.etc, "ts-exit-pending"), nil, 0600)
		}
	case cmd == "opkg install "+f.path:
		f.writes++
		if f.fault == "package" {
			return nil, nil, 1, nil
		}
		if f.fault != "verify" {
			for _, p := range []string{f.host.bin, f.host.init} {
				if e := os.WriteFile(p, nil, 0755); e != nil {
					f.t.Fatal(e)
				}
			}
		}
	default:
		f.t.Fatalf("unexpected command %s", cmd)
	}
	return []byte(out), nil, 0, nil
}
func TestAccessInstall(t *testing.T) {
	old := accessPins
	defer func() { accessPins = old }()
	digest := platform.SHA256Hex([]byte("good"))
	accessPins = "4.13.1-1,x86_64,4,100," + digest + ";"
	if pinnedAccess("4.13.1-1", "other", accessPins).digest != "" || pinnedAccess("4.13.2-1", "x86_64", accessPins).digest != "" {
		t.Fatal("foreign package selected")
	}
	for _, fault := range []string{"ok", "memory", "space", "tailscale", "download", "checksum", "preflight", "swap", "pending", "package", "verify", "existing"} {
		t.Run(fault, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOMENET_ETC", root)
			f := &accessFake{t: t, fault: fault}
			h := accessHost{f, root, filepath.Join(root, "bin"), filepath.Join(root, "init"), root, func(p accessPackage) string {
				if fault == "memory" || fault == "space" {
					return fault
				}
				return ""
			}}
			f.host = h
			if fault == "existing" {
				os.Symlink("absent", h.bin)
			}
			view := h.manage(map[string]any{"action": "status"})
			if view["state"] != "missing" || f.downloads != 0 || f.writes != 0 {
				t.Fatal(view)
			}
			if fault == "ok" {
				if view["revision"] != digest {
					t.Fatal(view)
				}
				for _, q := range []map[string]any{
					{"action": "install", "revision": digest},
					{"action": "install", "revision": "stale", "confirm": true},
					{"action": "install", "revision": digest, "confirm": true, "url": "https://example.invalid"},
					{"action": "install", "revision": digest, "confirm": false},
				} {
					h.manage(q)
				}
				if f.downloads != 0 || f.writes != 0 {
					t.Fatal("unconfirmed install")
				}
			}
			q := map[string]any{"action": "install", "confirm": true, "revision": digest}
			result := h.manage(q)
			expected := fault
			if fault == "swap" {
				expected = "checksum"
			}
			if fault == "pending" {
				expected = "existing"
			}
			if fault == "ok" {
				if result["state"] != "installed" {
					t.Fatal(result)
				}
				h.manage(q)
			} else if result["install_error"] != expected {
				t.Fatal(result)
			}
			n := 0
			if fault == "ok" || fault == "verify" || fault == "package" {
				n = 1
			}
			if f.writes != n {
				t.Fatalf("writes %d", f.writes)
			}
			if f.path != "" && exists(filepath.Dir(f.path)) {
				t.Fatal("leftover download")
			}
		})
	}
}
