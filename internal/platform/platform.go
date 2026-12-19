// Package platform is the only package allowed to touch the host: filesystem
// metadata, /proc, UCI and dmesg. Everything else consumes it. The only two
// subprocesses the read-only rpcd path may ever spawn are `uci` and `dmesg`;
// all file/proc metadata uses os.Stat / os.ReadFile / os.ReadDir natively.
package platform

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Config holds the resolved runtime locations (env-overridable, same names as
// the reference sh handler) and a per-request in-memory cache of UCI values.
type Config struct {
	OpenClashDir string
	BackupDir    string
	TXState      string
	Pending      string
	SnapshotDir  string
	LoadedConfig string
	MeminfoPath  string
	ProcDir      string
	MaxSnapshots int
	// EnvCheckCache is the envcheck cache status reads (never writes).
	EnvCheckCache string

	uciVals map[string]string
}

// EnvOr returns the configured nonempty value or the caller’s default.
func EnvOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Load builds the Config from HOMENET_* environment variables. UCI values are
// read once with a single `uci -q show openclash.config` (one fork) and cached
// for this request only — no cross-request cache, no file writes.
func Load() Config {
	c := LoadPaths()
	c.uciVals = loadUCI()
	return c
}

// LoadPaths resolves the same HOMENET_* locations as Load without running
// `uci` (zero forks): used by the task rpcd methods, which only need the
// tx-state / pending paths.
func LoadPaths() Config {
	oc := EnvOr("HOMENET_OPENCLASH_DIR", "/etc/openclash")
	bk := EnvOr("HOMENET_BACKUP_DIR", "/root/openclash_backups")
	max := 50
	if v := os.Getenv("HOMENET_MAX_SNAPSHOTS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			max = n
		}
	}
	return Config{
		OpenClashDir:  oc,
		BackupDir:     bk,
		TXState:       EnvOr("HOMENET_TX_STATE", filepath.Join(bk, "tx-state.json")),
		Pending:       EnvOr("HOMENET_PENDING", filepath.Join(bk, "pending")),
		SnapshotDir:   EnvOr("HOMENET_SNAPSHOT_DIR", bk),
		LoadedConfig:  EnvOr("HOMENET_LOADED_CONFIG", filepath.Join(oc, "OpenClash-v3.1.2-Final.yaml")),
		MeminfoPath:   MeminfoPath(),
		ProcDir:       EnvOr("HOMENET_PROC_DIR", "/proc"),
		MaxSnapshots:  max,
		EnvCheckCache: EnvOr("HOMENET_ENVCHECK_CACHE", DefaultEnvCheckCache),
		uciVals:       map[string]string{},
	}
}

// loadUCI reads all openclash.config.* keys with one `uci show` invocation.
func loadUCI() map[string]string {
	m := map[string]string{}
	out, err := exec.Command("uci", "-q", "show", "openclash.config").Output()
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			continue
		}
		key := strings.TrimPrefix(line[:eq], "openclash.config.")
		val := strings.Trim(line[eq+1:], "'")
		m[key] = val
	}
	return m
}

// CommandExists reports whether a command is resolvable on PATH (the reference
// handler's `command -v`).
func CommandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// UCIGet returns a cached openclash.config.<key> value (loaded once per
// request). Empty result means unavailable.
func (c *Config) UCIGet(key string) string {
	return c.uciVals[key]
}

// resolveAuditConfig implements the reference handler: UCI config_path when
// present-and-confined, else the known LOADED_CONFIG; any `..`, symlink or
// escape outside OPENCLASH_DIR rejects the candidate (empty result).
func (c *Config) ResolveAuditConfig() string {
	cand := ""
	cfg := c.UCIGet("config_path")
	if cfg != "" {
		if !hasDotDot(cfg) {
			if s, ok := confinedRegularReadable(c.OpenClashDir, cfg); ok {
				cand = s
			}
		}
	} else if s, ok := confinedRegularReadable(c.OpenClashDir, c.LoadedConfig); ok {
		cand = s
	}
	if cand == "" {
		return ""
	}
	// Canonicalize (EvalSymlinks) and re-confirm containment to close
	// intermediate symlink escapes.
	if r, err := filepath.EvalSymlinks(cand); err == nil && r != "" {
		if isWithin(c.OpenClashDir, r) {
			return r
		}
		return ""
	}
	return cand
}

func hasDotDot(p string) bool {
	for _, part := range strings.Split(filepath.ToSlash(p), "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func confinedRegularReadable(root, p string) (string, bool) {
	if !isWithin(root, p) {
		return "", false
	}
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", false
	}
	return p, true
}

func isWithin(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// RunningCore takes the PID and configuration evidence from the same argv.
// Never treat a shell mentioning the core or a transient config test as a daemon.
func (c *Config) RunningCore(audit string) (pid, loaded string) {
	entries, err := os.ReadDir(c.ProcDir)
	if err != nil {
		return "", ""
	}
	root := c.OpenClashDir + "/"
	var buf [procCmdlineMax]byte
	for _, e := range entries {
		if !e.IsDir() || !isDigits(e.Name()) {
			continue
		}
		f, err := os.Open(filepath.Join(c.ProcDir, e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		// Reuse one buffer for the whole scan. Only split a core's arguments.
		n, _ := f.Read(buf[:])
		f.Close()
		exe, rest, _ := bytes.Cut(buf[:n], []byte{0})
		if !bytes.HasPrefix(exe, []byte(root)) {
			continue
		}
		switch string(exe[len(root):]) {
		case "clash", "core/clash", "core/clash_meta", "core/clash_tun":
		default:
			continue
		}
		if n == len(buf) || buf[n-1] != 0 {
			return e.Name(), "" // do not infer a path from a truncated argv
		}
		args := strings.Split(string(rest), "\x00")
		if argvContains(args, []string{"-t"}) {
			continue
		}
		if pid != "" {
			return pid, "" // multiple cores: cannot attribute a loaded config
		}
		pid, loaded = e.Name(), c.matchLoadedConfig(audit, args)
	}
	return pid, loaded
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// OpenClash renders config/<name> to <name> before startup. The two files
// may differ. Only accept this exact mapping for the validated UCI source.
func (c *Config) matchLoadedConfig(audit string, args []string) string {
	if audit == "" {
		return ""
	}
	var path string
	for i, arg := range args {
		if arg == "--" {
			break
		}
		if arg != "-f" && !strings.HasPrefix(arg, "-f=") {
			continue
		}
		if path != "" {
			return ""
		}
		if arg == "-f" && i+1 < len(args) {
			path = args[i+1]
		} else {
			path = strings.TrimPrefix(arg, "-f=")
		}
		if !filepath.IsAbs(path) {
			return ""
		}
	}
	if path == audit {
		return audit
	}
	if c.UCIGet("config_path") != audit || filepath.Dir(audit) != filepath.Join(c.OpenClashDir, "config") ||
		path != filepath.Join(c.OpenClashDir, filepath.Base(audit)) {
		return ""
	}
	switch strings.ToLower(filepath.Ext(audit)) {
	case ".yaml", ".yml":
		if _, ok := confinedRegularReadable(c.OpenClashDir, path); ok {
			return path
		}
	}
	return ""
}

// ProcessAge returns the core uptime in seconds from /proc/<pid>/stat and
// /proc/uptime, or false when unavailable.
func (c *Config) ProcessAge(pid string) (string, bool) {
	statB, err := os.ReadFile(filepath.Join(c.ProcDir, pid, "stat"))
	if err != nil {
		return "", false
	}
	upB, err := os.ReadFile(filepath.Join(c.ProcDir, "uptime"))
	if err != nil {
		return "", false
	}
	up := strings.Fields(string(upB))
	if len(up) == 0 {
		return "", false
	}
	uptime, err := strconv.ParseFloat(up[0], 64)
	if err != nil {
		return "", false
	}
	// starttime is field 22 (1-based) in /proc/<pid>/stat.
	f := strings.Fields(string(statB))
	if len(f) < 22 {
		return "", false
	}
	start, err := strconv.ParseFloat(f[21], 64)
	if err != nil {
		return "", false
	}
	hz := float64(100)
	age := uptime - start/hz
	if age < 0 {
		age = 0
	}
	return strconv.Itoa(int(age)), true
}

// MeminfoPath resolves just the memory source without building all the
// unrelated config paths on each admission check.
func MeminfoPath() string { return EnvOr("HOMENET_PROC_MEMINFO", "/proc/meminfo") }

// AvailableKB always takes a fresh sample. Do not treat malformed or
// overflowing values as usable memory. Zero is a valid, low sample.
func AvailableKB(path string) (int, bool) {
	_, free, ok := readMemory(path)
	n, err := strconv.Atoi(free)
	if !ok || err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// Meminfo returns total_kb and available_kb (falling back to MemFree), or false.
func (c *Config) Meminfo() (total, avail string, ok bool) {
	return readMemory(c.MeminfoPath)
}

func readMemory(path string) (total, avail string, ok bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", false
	}
	var totalKB, availKB, freeKB string
	for rest := string(b); rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		switch {
		case strings.HasPrefix(line, "MemTotal:"):
			totalKB = secondField(line)
		case strings.HasPrefix(line, "MemAvailable:"):
			availKB = secondField(line)
		case strings.HasPrefix(line, "MemFree:"):
			freeKB = secondField(line)
		}
	}
	if availKB == "" {
		availKB = freeKB
	}
	if totalKB == "" || availKB == "" {
		return "", "", false
	}
	return totalKB, availKB, true
}

func secondField(line string) string {
	f := strings.Fields(line)
	if len(f) < 2 {
		return ""
	}
	return f[1]
}

// OOMCount returns the case-insensitive count of "oom" lines from dmesg, or
// false when dmesg is unavailable/failed.
func (c *Config) OOMCount() (string, bool) {
	out, err := exec.Command("dmesg").Output()
	if err != nil {
		return "", false
	}
	n := 0
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(strings.ToLower(line), "oom") {
			n++
		}
	}
	return strconv.Itoa(n), true
}

// TXField extracts the first `"field": "value"` (string) from tx-state.json.
func (c *Config) TXField(field string) string {
	b, err := os.ReadFile(c.TXState)
	if err != nil {
		return ""
	}
	// Match the reference handler's sed extraction (quoted field + quoted string value).
	idx := 0
	content := string(b)
	key := `"` + field + `"`
	for {
		p := strings.Index(content[idx:], key)
		if p < 0 {
			return ""
		}
		p += idx
		rest := content[p+len(key):]
		rest = strings.TrimLeft(rest, " \t\r\n")
		if !strings.HasPrefix(rest, ":") {
			idx = p + len(key)
			continue
		}
		rest = strings.TrimLeft(rest[1:], " \t\r\n")
		if !strings.HasPrefix(rest, "\"") {
			idx = p + len(key)
			continue
		}
		end := strings.IndexByte(rest[1:], '"')
		if end < 0 {
			return ""
		}
		return rest[1 : 1+end]
	}
}

// Snapshot is one enumerated snapshot (os.Stat native metadata; archive bodies
// are never opened).
type Snapshot struct {
	Name  string
	Size  int64
	Mtime string
}

// Snapshots enumerates valid snapshots in the directory. It skips symlinks and
// names not matching the engine naming, never reads archive content, and stops
// collecting after max (truncated=true).
func (c *Config) Snapshots(max int) (items []Snapshot, total int, truncated bool, latestEpoch int64, latestMtime string) {
	entries, err := os.ReadDir(c.SnapshotDir)
	if err != nil {
		return nil, 0, false, 0, ""
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if !SnapshotNameValid(e.Name()) {
			continue
		}
		fi, err := os.Stat(filepath.Join(c.SnapshotDir, e.Name()))
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		total++
		ep := fi.ModTime().Unix()
		if ep > latestEpoch {
			latestEpoch = ep
			latestMtime = fi.ModTime().Format("2006-01-02 15:04:05.000000000 -0700")
		}
		if len(items) >= max {
			truncated = true
			continue
		}
		items = append(items, Snapshot{
			Name:  e.Name(),
			Size:  fi.Size(),
			Mtime: fi.ModTime().Format("2006-01-02 15:04:05.000000000 -0700"),
		})
	}
	return items, total, truncated, latestEpoch, latestMtime
}

// SnapshotNameValid enforces the strict engine naming:
// openclash-backup-<YYYYmmdd-HHMMSS>-<pid>-<8hex>.tar.gz
func SnapshotNameValid(name string) bool {
	return reSnapshotName.MatchString(name)
}

var reSnapshotName = regexp.MustCompile(`^openclash-backup-[0-9]{8}-[0-9]{6}-[0-9]+-[0-9a-fA-F]{8}\.tar\.gz$`)

// RollbackSnapshotNameOK is the single rollback-entry name gate (CLI
// `rollback <snap>` and the G3 task_start_rollback parameter). It accepts
// the same family bash picks implicitly (`openclash-backup-*.tar.gz`),
// including legacy names such as openclash-backup-20260101-000000.tar.gz,
// and rejects control characters (CR/LF included), a leading '-', "." and
// "..". Path checks ('/', "..", BACKUP_DIR, symlinks) are separate.
func RollbackSnapshotNameOK(base string) bool {
	if base == "." || base == ".." || strings.HasPrefix(base, "-") {
		return false
	}
	for _, r := range base {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return reRollbackName.MatchString(base)
}

var reRollbackName = regexp.MustCompile(`^openclash-backup-[^/]+\.tar\.gz$`)

// FetchURLToFile performs one HTTPS GET with the pinned GitHub host policy
// already validated by the caller. The request config (including any
// Authorization header) is passed to curl on stdin via -K -, so a PAT never
// appears in the process argv. Returns the final URL and HTTP status.
var ErrFetchTooLarge = errors.New("fetch exceeds size limit")

type FetchResult struct {
	FinalURL string
	HTTPCode int
}
