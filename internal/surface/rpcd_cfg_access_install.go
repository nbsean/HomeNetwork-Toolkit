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
	version, arch, digest string
	size, installed       int
}

type accessHost struct {
	run                 platform.Runner
	etc, bin, init, tmp string
	resources           func(accessPackage) string
}

func accessResources(pkg accessPackage) string {
	_, free, ok := platform.LoadPaths().Meminfo()
	kb, err := strconv.Atoi(free)
	if !ok || err != nil || kb < 24576+(pkg.size+1023)/1024 {
		return "memory"
	}
	mount := "/"
	if exists("/overlay") {
		mount = "/overlay"
	}
	flash, err := platform.Statfs(mount)
	temp, e := platform.Statfs("/tmp")
	if err != nil || e != nil || flash.AvailableBytes < uint64(pkg.installed)+(2<<20) ||
		temp.AvailableBytes < uint64(pkg.size)+(2<<20) {
		return "space"
	}
	return ""
}

func (h accessHost) command(name string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	out, _, rc, err := h.run.Run(ctx, name, args, nil)
	return string(out), err == nil && rc == 0
}

func (h accessHost) installed(name string) (string, string) {
	raw, ok := h.command("opkg", "status", name)
	if !ok {
		return "", ""
	}
	var version, arch string
	found, active := false, false
	for _, line := range strings.Split(raw, "\n") {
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
		if len(f) != 5 || f[0] != version || f[1] != arch || len(f[4]) != 64 {
			continue
		}
		size, e := strconv.Atoi(f[2])
		installed, err := strconv.Atoi(f[3])
		if e == nil && err == nil && size > 0 && size <= 8<<20 && installed > 0 && installed <= 32<<20 {
			return accessPackage{version, arch, f[4], size, installed}
		}
	}
	return accessPackage{}
}

func (h accessHost) check(pkg accessPackage) string {
	for _, p := range []string{h.bin, h.init, filepath.Join(h.etc, "ts-exit-boot"), filepath.Join(h.etc, "ts-exit-pending")} {
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			return "existing"
		}
	}
	if out, ok := h.command("opkg", "list-installed", "homenet-access"); !ok || strings.TrimSpace(out) != "" {
		return "existing"
	}
	if v, _ := h.installed("tailscale"); v == "" {
		return "tailscale"
	}
	if _, ok := h.command("tailscale", "version"); !ok {
		return "tailscale"
	}
	return h.resources(pkg)
}

func (h accessHost) plan() (accessPackage, string) {
	version, arch := h.installed("homenet")
	pkg := pinnedAccess(version, arch, accessPins)
	if pkg.digest == "" {
		return pkg, "unsupported"
	}
	return pkg, h.check(pkg)
}

func (h accessHost) install(pkg accessPackage) string {
	dir, err := os.MkdirTemp(h.tmp, "hn-access-")
	if err != nil {
		return "space"
	}
	defer os.RemoveAll(dir)
	file := "homenet-access_" + pkg.version + "_" + pkg.arch + ".ipk"
	path := filepath.Join(dir, file)
	url := "https://github.com/nbsean/HomeNetwork-Toolkit/releases/download/v" + strings.TrimSuffix(pkg.version, "-1") + "/" + file
	if _, ok := h.command("curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5", "--connect-timeout", "5", "--max-time", "20", "--max-filesize", strconv.Itoa(pkg.size), "-o", path, url); !ok {
		return "download"
	}
	verify := func() bool {
		hash, e := platform.RegularSHA256(path, pkg.size)
		return e == nil && hash == pkg.digest
	}
	if !verify() {
		return "checksum"
	}
	if _, ok := h.command("opkg", "--noaction", "install", path); !ok {
		return "preflight"
	}
	// Validate again after staging. Never grant the browser a package path,
	// version, URL or opkg flags. Do not interrupt opkg during a flash write.
	next, reason := h.plan()
	if reason != "" {
		return reason
	}
	if next != pkg || !verify() {
		return "checksum"
	}
	_, _, rc, e := h.run.Run(context.Background(), "opkg", []string{"install", path}, nil)
	if e != nil || rc != 0 {
		return "package"
	}
	v, a := h.installed("homenet-access")
	if v != pkg.version || a != pkg.arch {
		return "verify"
	}
	for _, p := range []string{h.bin, h.init} {
		f, err := os.Lstat(p)
		if err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0111 == 0 {
			return "verify"
		}
	}
	return ""
}

func missingAccess(reason string) map[string]any {
	return map[string]any{"state": "missing", "install_error": reason}
}

func (h accessHost) manage(q map[string]any) map[string]any {
	switch q["action"] {
	case "status", "inspect":
		pkg, reason := h.plan()
		if reason != "" {
			return missingAccess(reason)
		}
		return map[string]any{"state": "missing", "install_version": pkg.version, "install_arch": pkg.arch, "revision": pkg.digest}
	case "install":
		if len(q) != 3 || q["confirm"] != true || q["revision"] == nil {
			return cfgErr(codeInvalidParam)
		}
		return withCfgLock(func(_ string) map[string]any {
			if taskBusy() {
				return cfgErr(codeBusy)
			}
			pkg, reason := h.plan()
			if reason != "" {
				return missingAccess(reason)
			}
			if q["revision"] != pkg.digest {
				return cfgErr(codeConflict)
			}
			if err := h.install(pkg); err != "" {
				return missingAccess(err)
			}
			return map[string]any{"state": "installed"}
		})
	default:
		return cfgErr(codeInvalidParam)
	}
}
