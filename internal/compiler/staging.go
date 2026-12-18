package compiler

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// Pending generations are volatile on stock OpenWrt. The applied manifest
// stays beside the persistent recovery data. Custom staging roots stay intact.
//
//	v4/active.json                      manifest of the generation awaiting apply
//	v4/applied.json                     manifest of the last applied generation
//	v4/generations/<gen>/HomeNet-v4.yaml
//
// Only Stage writes a generation, and it only accepts a Validated value.
// Every other function here is a read-only query except Promote and
// MarkApplied, which the transaction engine calls under its lock.

const (
	stagingSub  = "v4"
	activeName  = "active.json"
	appliedName = "applied.json"
	maxManifest = 64 << 10
)

var reGen = regexp.MustCompile(`^g4-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

// reTaskID is the task id form (same pattern as task.reTaskID; compiled
// once, not per TaskGeneration call).
var reTaskID = regexp.MustCompile(`^t-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

// ValidGenerationID reports the v4 generation id format.
func ValidGenerationID(s string) bool { return reGen.MatchString(s) }

// Manifest is the generation record. It carries digests and structural
// counts only: no credential, no path outside the staging area.
type Manifest struct {
	SchemaVersion   int       `json:"schema_version"`
	GenerationID    string    `json:"generation_id"`
	CompilerVersion string    `json:"compiler_version"`
	CreatedAt       string    `json:"created_at"`
	IntentSHA256    string    `json:"intent_sha256"`
	SecretsSHA256   string    `json:"secrets_sha256"`
	ConfigSHA256    string    `json:"config_sha256"`
	Stats           Stats     `json:"stats"`
	Findings        []Finding `json:"findings"`
}

// Errors of the generation contract.
var (
	ErrNotValidated = errors.New("not a validated config")
	ErrNoStaging    = errors.New("no active v4 generation")
	ErrStale        = errors.New("stale_generation")
)

// StagingDir is the v4 staging directory under the engine staging dir.
func StagingDir(stagingRoot string) string { return filepath.Join(stagingRoot, stagingSub) }

func PendingDir(dir string) string {
	if dir == "/etc/openclash/sec_providers/.staging/v4" {
		return "/var/run/homenet-v4"
	}
	return dir
}

func newGenID(now time.Time) (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "g4-" + now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:]), nil
}

// Stage writes v as the new active generation and returns its id. The
// previous active generation (if any) is replaced; its directory removed.
func Stage(dir string, v Validated) (Manifest, error) {
	if !v.ok || len(v.text) == 0 {
		return Manifest{}, ErrNotValidated
	}
	if err := platform.EnsurePrivateDir(dir); err != nil {
		return Manifest{}, err
	}
	dir = PendingDir(dir)
	gens := filepath.Join(dir, "generations")
	for _, d := range []string{dir, gens} {
		if err := platform.EnsurePrivateDir(d); err != nil {
			return Manifest{}, err
		}
	}
	id, err := newGenID(time.Now())
	if err != nil {
		return Manifest{}, err
	}
	gdir := filepath.Join(gens, id)
	if err := platform.EnsurePrivateDir(gdir); err != nil {
		return Manifest{}, err
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(gdir)
		}
	}()
	if err := platform.WritePrivateFile(filepath.Join(gdir, ConfigName), v.text); err != nil {
		return Manifest{}, err
	}
	man := Manifest{SchemaVersion: 1, GenerationID: id, CompilerVersion: Version, CreatedAt: time.Now().UTC().Format(time.RFC3339),
		IntentSHA256: v.intentSHA256, SecretsSHA256: v.secretsSHA256, ConfigSHA256: sha256Hex(v.text), Stats: v.stats, Findings: v.Findings()}
	if man.Findings == nil {
		man.Findings = []Finding{}
	}
	old, _ := readManifest(filepath.Join(dir, activeName))
	if err := writeManifest(filepath.Join(dir, activeName), man); err != nil {
		return Manifest{}, err
	}
	if old.GenerationID != "" && old.GenerationID != id && ValidGenerationID(old.GenerationID) {
		_ = os.RemoveAll(filepath.Join(gens, old.GenerationID))
	}
	published = true
	return man, nil
}

func writeManifest(path string, m Manifest) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return platform.WritePrivateFile(path, append(b, '\n'))
}

func readManifest(path string) (Manifest, error) {
	var m Manifest
	b, err := platform.ReadRegularFile(path, maxManifest)
	if err != nil {
		return m, ErrNoStaging
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&m) != nil || m.SchemaVersion != 1 || !ValidGenerationID(m.GenerationID) {
		return Manifest{}, ErrNoStaging
	}
	return m, nil
}

// Active is the read-only query of the active generation.
func Active(dir string) (Manifest, error) {
	return readManifest(filepath.Join(PendingDir(dir), activeName))
}

// Applied is the read-only query of the last applied generation.
func Applied(dir string) (Manifest, error) { return readManifest(filepath.Join(dir, appliedName)) }

// SaveAppliedRecord keeps only metadata for a managed snapshot, never the draft or secrets.
func SaveAppliedRecord(dir, cfg, record string) error {
	m, err := Applied(dir)
	if err != nil {
		return nil
	}
	raw, err := platform.ReadRegularFile(cfg, 4<<20)
	if err != nil || sha256Hex(raw) != m.ConfigSHA256 {
		return nil
	}
	return writeManifest(record, m)
}

// RestoreAppliedRecord is called only after a verified, healthy restore. A missing
// legacy record or a mismatch must never make a different generation look applied.
func RestoreAppliedRecord(dir, cfg, record string) error {
	m, err := readManifest(record)
	if err != nil {
		return err
	}
	raw, err := platform.ReadRegularFile(cfg, 4<<20)
	if err != nil || sha256Hex(raw) != m.ConfigSHA256 {
		return ErrStale
	}
	return writeManifest(filepath.Join(dir, appliedName), m)
}

// GroupNames is the read-only set of proxy-group names of the applied
// (live) generation and the active (staged) one, from their manifests'
// structural stats (B1: task_start_probe groups validation). ok=false
// when neither manifest is readable.
func GroupNames(dir string) (map[string]bool, bool) {
	out, ok := map[string]bool{}, false
	for _, f := range []func(string) (Manifest, error){Applied, Active} {
		if m, err := f(dir); err == nil {
			ok = true
			for g := range m.Stats.Groups {
				out[g] = true
			}
		}
	}
	return out, ok
}

// CheckGeneration is the apply entry check (read-only): the active
// generation must exist and carry want.
func CheckGeneration(dir, want string) error {
	m, err := Active(dir)
	if err != nil {
		return err
	}
	if m.GenerationID != want {
		return ErrStale
	}
	return nil
}

// Staged is the verified active generation handed to Promote.
type Staged struct {
	Manifest Manifest
	Config   string // absolute staged config path
}

// VerifyStaged is the locked re-check before any side effect: the active
// generation exists, matches the requested generation, its config digest is
// intact and the current intent/secrets digests are the ones it was
// compiled from. Any mismatch is ErrStale.
func VerifyStaged(dir, want string, md Mode) (Staged, error) {
	m, err := Active(dir)
	if err != nil {
		return Staged{}, err
	}
	cfg := filepath.Join(PendingDir(dir), "generations", m.GenerationID, ConfigName)
	b, err := platform.ReadRegularFile(cfg, 4<<20)
	switch {
	case err != nil:
		return Staged{}, ErrNoStaging
	case m.GenerationID != want,
		!md.V4(), m.IntentSHA256 != md.IntentSHA256, m.SecretsSHA256 != md.SecretsSHA256,
		sha256Hex(b) != m.ConfigSHA256:
		return Staged{}, ErrStale
	}
	return Staged{Manifest: m, Config: cfg}, nil
}

// Promote installs the staged config at target (atomic, 0600).
func Promote(s Staged, target string) error {
	b, err := platform.ReadRegularFile(s.Config, 4<<20)
	if err != nil || sha256Hex(b) != s.Manifest.ConfigSHA256 {
		return ErrStale
	}
	if err := platform.EnsurePrivateDir(filepath.Dir(target)); err != nil {
		return err
	}
	return platform.WritePrivateIfChanged(target, b)
}

// ErrAppliedCleanup means the record is durable. Retiring the staged copy
// failed, so repeating the apply just to clean up would be misleading.
var ErrAppliedCleanup = errors.New("applied, staging cleanup incomplete")

// MarkApplied records the generation as applied and retires its staging.
func MarkApplied(dir string, s Staged) error {
	if err := writeManifest(filepath.Join(dir, appliedName), s.Manifest); err != nil {
		return err
	}
	dir = PendingDir(dir)
	if cur, err := Active(dir); err != nil {
		if _, statErr := os.Lstat(filepath.Join(dir, activeName)); !os.IsNotExist(statErr) {
			return ErrAppliedCleanup
		}
	} else if cur.GenerationID == s.Manifest.GenerationID {
		if err := os.Remove(filepath.Join(dir, activeName)); err != nil && !os.IsNotExist(err) {
			return ErrAppliedCleanup
		}
	}
	if err := os.RemoveAll(filepath.Join(dir, "generations", s.Manifest.GenerationID)); err != nil {
		return ErrAppliedCleanup
	}
	return nil
}

// TaskGeneration reads generation_id from a task record (read-only), so
// render_report can bind a task_id without importing the task package.
func TaskGeneration(runDir, taskID string) (string, bool) {
	if !reTaskID.MatchString(taskID) {
		return "", false
	}
	b, err := platform.ReadRegularFile(filepath.Join(runDir, "tasks", taskID+".json"), 64<<10)
	if err != nil {
		return "", false
	}
	var rec struct {
		GenerationID string `json:"generation_id"`
	}
	if json.Unmarshal(b, &rec) != nil {
		return "", false
	}
	return rec.GenerationID, true
}

// UCIIPv6 is the A10 derivation of ipv6_enable / ipv6_dns.
func UCIIPv6(md Mode) string {
	if md.V4() && asMap(md.Intent.Doc["general"])["ipv6"] == false {
		return "0"
	}
	return "1"
}
