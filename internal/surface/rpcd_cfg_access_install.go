// SPDX-License-Identifier: GPL-3.0-or-later
package surface

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Populated by the release builder after packaging the companion IPKs.
// A local build without trusted pins cannot install downloaded packages.
var accessPins string

type accessPackage struct {
	version, arch, digest, program, service string
	size, installed                         int
}

type accessHost struct {
	run                 platform.Runner
	etc, bin, init, tmp string
	resources           func(accessPackage) string
	ctx                 context.Context
}

func newAccessHost() accessHost {
	return accessHost{run: platform.ExecRunner{}, etc: cfgDir(), bin: "/usr/bin/homenet-access",
		init: "/etc/init.d/homenet-access", tmp: platform.TaskRunDir(), resources: accessResources,
		ctx: context.Background()}
}

func accessResources(pkg accessPackage) string {
	kb, ok := platform.AvailableKB(platform.MeminfoPath())
	if !ok || kb < 24576+(pkg.size+1023)/1024 {
		return "memory"
	}
	mount := "/"
	if exists("/overlay") {
		mount = "/overlay"
	}
	flash, err := platform.Statfs(mount)
	temp, e := platform.Statfs("/tmp")
	// The task slot is normally tmpfs. Check it too if it is a separate mount.
	dir := platform.TaskRunDir()
	if !exists(dir) {
		dir = filepath.Dir(dir)
	}
	slot, se := platform.Statfs(dir)
	if se != nil || slot.AvailableBytes < uint64(pkg.size)+(2<<20) {
		return "space"
	}
	if err != nil || e != nil || flash.AvailableBytes < uint64(pkg.installed)+(2<<20) ||
		temp.AvailableBytes < uint64(pkg.size)+(2<<20) {
		return "space"
	}
	return ""
}

func (h *accessHost) command(name string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(h.ctx, 25*time.Second)
	defer cancel()
	out, _, rc, err := h.run.Run(ctx, name, args, nil)
	return string(out), err == nil && rc == 0
}

func (h *accessHost) installed(name string) (string, string) {
	raw, ok := h.command("opkg", "status", name)
	if !ok {
		return "", ""
	}
	var version, arch string
	found, active := false, false
	for raw != "" {
		var line string
		line, raw, _ = strings.Cut(raw, "\n")
		key, value, _ := strings.Cut(line, ": ")
		switch key {
		case "Package":
			if found || value != name {
				return "", ""
			}
			found = true
		case "Status":
			active = strings.HasPrefix(value, "install ") && strings.HasSuffix(value, " installed")
		case "Version":
			version = value
		case "Architecture":
			arch = value
		}
	}
	if !found || !active {
		return "", ""
	}
	return version, arch
}

func pinnedAccess(version, arch, pins string) accessPackage {
	for _, entry := range strings.Split(pins, ";") {
		f := strings.Split(entry, ",")
		if len(f) != 7 || len(f[5]) != 64 || len(f[6]) != 64 || f[0] != version || f[1] != arch || len(f[4]) != 64 {
			continue
		}
		size, e := strconv.Atoi(f[2])
		installed, err := strconv.Atoi(f[3])
		if e == nil && err == nil && size > 0 && size <= 8<<20 && installed > 0 && installed <= 32<<20 {
			return accessPackage{version, arch, f[4], f[5], f[6], size, installed}
		}
	}
	return accessPackage{}
}

func (h *accessHost) check(pkg accessPackage) string {
	for _, p := range []string{h.bin, h.init, filepath.Join(h.etc, "ts-exit-boot"), filepath.Join(h.etc, "ts-exit-pending")} {
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			return "existing"
		}
	}
	if out, ok := h.command("opkg", "list-installed", "homenet-access"); !ok || strings.TrimSpace(out) != "" {
		return "existing"
	}
	// Reject low headroom before launching even the Tailscale version check.
	if reason := h.resources(pkg); reason != "" {
		return reason
	}
	if v, _ := h.installed("tailscale"); v == "" {
		return "tailscale"
	}
	if _, ok := h.command("tailscale", "version"); !ok {
		return "tailscale"
	}
	return h.resources(pkg)
}

func (h *accessHost) selected() (accessPackage, string) {
	version, arch := h.installed("homenet")
	pkg := pinnedAccess(version, arch, accessPins)
	if pkg.digest == "" {
		return pkg, "unsupported"
	}
	return pkg, ""
}

func (h *accessHost) plan() (accessPackage, string) {
	pkg, reason := h.selected()
	if reason != "" {
		return pkg, reason
	}
	return pkg, h.check(pkg)
}

func installedExecutable(f os.FileInfo, e error) bool {
	return e == nil && f.Mode().IsRegular() && f.Size() > 0 && f.Mode().Perm()&0111 != 0
}

func (h *accessHost) verified(pkg accessPackage) bool {
	v, a := h.installed("homenet-access")
	match := func(path, want string) bool {
		if !installedExecutable(os.Lstat(path)) {
			return false
		}
		got, err := platform.RegularSHA256(path, pkg.installed)
		return err == nil && got == want
	}
	return v == pkg.version && a == pkg.arch && match(h.bin, pkg.program) && match(h.init, pkg.service)
}

func (h *accessHost) pending() string { return filepath.Join(h.etc, ".access-install-pending") }
func (h *accessHost) path() string    { return filepath.Join(h.tmp, "homenet-access.ipk") }

// After a lost runner even opkg may still be alive. Only a confirmed
// installation or a provably empty target can leave the uncertain state.
// Never run a partly installed management binary.
func (h *accessHost) reconcile() string {
	pin, err := platform.ReadRegularFile(h.pending(), 64)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil || len(pin) != 64 || strings.Trim(string(pin), "0123456789abcdef") != "" {
		return "verify"
	}
	if live, known := platform.ProcArgvRunning("install", h.path()); live || !known {
		return "verify"
	}
	pkg, reason := h.selected()
	// A previous package may have left its checkpoint across an upgrade.
	// The marker never authorizes a write. Only current payload hashes
	// can confirm a completed install, even when the pin itself matches.
	if reason != "" {
		return "verify"
	}
	if h.verified(pkg) {
		return ""
	}
	if v, a := h.installed("homenet-access"); v != "" && (v != pkg.version || a != pkg.arch) {
		return "version"
	}
	if data, ok := h.command("opkg", "status", "homenet-access"); !ok || strings.TrimSpace(data) != "" {
		return "verify"
	}
	for _, p := range []string{h.bin, h.init} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			return "verify"
		}
	}
	return "interrupted"
}

func missingAccess(reason string) map[string]any {
	return map[string]any{"state": "missing", "install_error": reason}
}
