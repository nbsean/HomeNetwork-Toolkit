// SPDX-License-Identifier: GPL-3.0-or-later

package runtime

import (
	"context"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

type digestKey struct{}
type coreDigest struct {
	sync.Mutex
	path, sum string
	info      os.FileInfo
}

// WithCoreDigest shares one verified core read between the serial probes,
// candidate check and status refresh of a single sync. Never persisted.
func WithCoreDigest(ctx context.Context) context.Context {
	return context.WithValue(ctx, digestKey{}, new(coreDigest))
}
func CoreDigest(ctx context.Context, path string) (string, error) {
	d, _ := ctx.Value(digestKey{}).(*coreDigest)
	if d == nil {
		return policy.SHA256File(path)
	}
	d.Lock()
	defer d.Unlock()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return policy.SHA256File(path)
	}
	if d.info != nil && path == d.path && platform.SameRevision(d.info, info) {
		return d.sum, nil
	}
	d.info = nil
	sum, err := policy.SHA256File(path)
	if err != nil {
		return "", err
	}
	if after, err := os.Lstat(path); err == nil && platform.SameRevision(info, after) {
		d.path, d.sum, d.info = path, sum, after
	}
	return sum, nil
}

// Cache only successful synthetic feature probes. The complete candidate has an
// independent validation record tied to the actual provider files.
type featureProbe struct {
	bin, dir string
	test     CoreProbe
	memory   func() bool
	readOnly bool
}

func probeMemoryOK() bool {
	_, available, ok := (platform.Config{MeminfoPath: "/proc/meminfo"}).Meminfo()
	return ok && atoi(available) >= envProbeMinKiB
}

func (p *featureProbe) Test(ctx context.Context, cfg []byte) (int, bool) {
	var path, digest string
	if p.dir != "" {
		path = filepath.Join(p.dir, "feature-"+policy.SHA256Bytes(cfg))
		digest, _ = CoreDigest(ctx, p.bin)
		if digest != "" {
			data, info, err := platform.ReadRegularFileInfo(path, len(digest))
			if err == nil && info.Mode().Perm() == 0600 && string(data) == digest {
				return 0, true
			}
		}
	}
	// Only release scratch space on a miss, before checking the same
	// memory floor and spawning a separate packed core.
	debug.FreeOSMemory()
	if !p.memory() || ctx.Err() != nil {
		return -1, false
	}
	code, ran := p.test.Test(ctx, cfg)
	if code == 0 && ran && !p.readOnly && digest != "" {
		if current, err := policy.SHA256File(p.bin); err == nil && current == digest {
			_ = platform.WritePrivateFile(path, []byte(digest))
		}
	}
	return code, ran
}

// A packed core unpacks even for -v. Cache only parsed fields, never stdout.
// Full candidate checks have a separate, input-bound validity window.
func (p *featureProbe) version(ctx context.Context, run platform.Runner) (string, string) {
	digest, err := CoreDigest(ctx, p.bin)
	if err != nil {
		return coreVersionSmart(ctx, run, p.bin)
	}
	path := filepath.Join(p.dir, "core-version")
	if v, s, _ := cachedVersion(path, digest); s != "" {
		return v, s
	}
	debug.FreeOSMemory()
	v, s, flavor := coreVersionDetails(ctx, run, p.bin)
	if s != "" && !p.readOnly {
		if now, err := policy.SHA256File(p.bin); err == nil && now == digest {
			_ = platform.WritePrivateFile(path, []byte(digest+" "+s+" "+v+" "+flavor))
		}
	}
	return v, s
}

func cachedVersion(path, digest string) (string, string, string) {
	data, info, err := platform.ReadRegularFileInfo(path, 128)
	if err == nil && digest != "" && info.Mode().Perm() == 0600 {
		f := strings.Split(string(data), " ")
		if len(f) == 4 && f[0] == digest && (f[1] == "yes" || f[1] == "no") && (f[2] == "" || intent.CoreAtLeast(f[2], "v0.0.0")) {
			switch f[3] {
			case "unknown", "alpha", "alpha_smart", "meta":
				return f[2], f[1], f[3]
			}
		}
	}
	return "", "", ""
}

// After sync, avoid a second packed-core launch solely to refresh status.
// Doctor still performs a fresh version check when explicitly requested.
func syncVersion(ctx context.Context, bin string) (string, string) {
	p := SyncFeatureProbe(bin, true).(*featureProbe)
	if p.dir == "" {
		return "", ""
	}
	digest, err := CoreDigest(ctx, bin)
	if err != nil {
		return "", ""
	}
	v, _, flavor := cachedVersion(filepath.Join(p.dir, "core-version"), digest)
	return v, flavor
}

// The runtime directory is under /var/run, never a user-selected temp path.
func SyncFeatureProbe(bin string, dryRun bool) CoreProbe {
	p := &featureProbe{bin: bin, test: &execProbe{bin}, memory: probeMemoryOK, readOnly: dryRun}
	p.dir = probeCacheDir(platform.DefaultTaskRunDir, dryRun)
	return p
}

// CLI sync can precede the first Web task after boot. In that case the
// tmpfs task directory does not exist yet. Never chmod an existing path.
func probeCacheDir(dir string, readOnly bool) string {
	info, err := os.Lstat(dir)
	if !readOnly && os.IsNotExist(err) {
		if err = os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return ""
		}
		info, err = os.Lstat(dir)
	}
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return ""
	}
	return dir
}
