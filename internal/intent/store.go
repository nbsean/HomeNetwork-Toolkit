package intent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

const (
	// FileName is the intent document inside the configuration directory.
	FileName = "intent.json"
	// MaxFileBytes caps intent.json on read and write.
	MaxFileBytes = 48 << 10
	// LockName is the configuration write lock inside the directory.
	LockName = ".cfg.lock"
)

// Store errors.
var (
	ErrSchemaUnsupported = errors.New("intent schema version unsupported")
	ErrCorrupt           = errors.New("intent file invalid")
	ErrConflict          = errors.New("revision conflict")
	ErrTooLarge          = errors.New("intent too large")
)

// Path is the intent path inside dir.
func Path(dir string) string { return filepath.Join(dir, FileName) }

// Loaded is the read view of intent.json.
type Loaded struct {
	Present  bool
	Valid    bool
	Revision int
	SHA256   string // full hex digest of the file bytes ("" when absent)
	Doc      map[string]any
	Errors   vault.ValidationErrors
	Uses     []RefUse
}

// DecodeJSON decodes one JSON object with numbers kept exact and trailing
// data refused.
func DecodeJSON(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// Load reads and validates intent.json in dir (zero writes). A missing file
// is Present=false. A newer schema_version is ErrSchemaUnsupported.
func Load(dir string, lookup RefLookup) (Loaded, error) {
	var l Loaded
	b, err := platform.ReadRegularFile(Path(dir), MaxFileBytes)
	if os.IsNotExist(err) {
		l.Valid, l.Errors = true, vault.ValidationErrors{}
		return l, nil
	}
	if err != nil {
		return l, ErrCorrupt
	}
	l.Present = true
	sum := sha256.Sum256(b)
	l.SHA256 = hex.EncodeToString(sum[:])
	raw, err := DecodeJSON(b)
	if err != nil {
		return l, ErrCorrupt
	}
	m, _ := raw.(map[string]any)
	if m == nil {
		return l, ErrCorrupt
	}
	if sv, ok := m["schema_version"].(json.Number); ok {
		if n, err := strconv.Atoi(sv.String()); err == nil && n > SchemaVersion {
			return l, ErrSchemaUnsupported
		}
	}
	if rv, ok := m["revision"].(json.Number); ok {
		l.Revision, _ = strconv.Atoi(rv.String())
	}
	res := Validate(raw, lookup)
	l.Errors, l.Uses = res.Errors, res.Uses
	l.Valid = len(res.Errors) == 0
	if l.Valid {
		l.Doc = res.Doc
		l.Doc["revision"] = l.Revision
	}
	return l, nil
}

// Encode renders the normalized document with schema_version and revision.
func Encode(doc map[string]any, revision int) ([]byte, error) {
	out := map[string]any{}
	for k, v := range doc {
		out[k] = v
	}
	out["schema_version"] = SchemaVersion
	out["revision"] = revision
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if len(b) > MaxFileBytes {
		return nil, ErrTooLarge
	}
	return b, nil
}

// Unchanged compares the normalized document at the current revision.
// Never skip a rewrite needed to repair the file's owner, links or mode.
func Unchanged(dir string, doc map[string]any, revision int) bool {
	b, err := Encode(doc, revision)
	return err == nil && platform.MatchesPrivateFile(Path(dir), b)
}

// Save writes doc as revision atomically (0600) into dir.
func Save(dir string, doc map[string]any, revision int) error {
	b, err := Encode(doc, revision)
	if err != nil {
		return err
	}
	return platform.WritePrivateFile(Path(dir), b)
}

// InUse maps each credential reference to the sorted intent paths that use
// it.
func InUse(uses []RefUse) map[string][]string {
	out := map[string][]string{}
	for _, u := range uses {
		out[u.Ref] = append(out[u.Ref], u.Path)
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

// ScanRefs collects references from a stored intent file without the vault
// cross-check, so a deletion can be refused even if the intent is otherwise
// invalid. A missing file yields no references.
func ScanRefs(dir string) ([]RefUse, error) {
	b, err := platform.ReadRegularFile(Path(dir), MaxFileBytes)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrCorrupt
	}
	raw, err := DecodeJSON(b)
	if err != nil {
		return nil, ErrCorrupt
	}
	return Validate(raw, nil).Uses, nil
}

// Lock takes the non-blocking configuration write lock in dir. The caller
// must have created dir. platform.ErrLocked means another writer holds it.
func Lock(dir string) (func(), error) {
	f, err := platform.TryLockFileNoFollow(filepath.Join(dir, LockName))
	if err != nil {
		return nil, err
	}
	if err := recoverLocked(dir); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// Migrations is the schema migration chain: Migrations[n] upgrades a
// document from schema n to n+1. Schema 1 is current, so the chain is
// empty; the cold-backup path below is exercised by tests.
var Migrations = map[int]func(map[string]any) (map[string]any, error){}

// ColdBackup copies the current intent.json and secrets.yaml (when present)
// to <name>.v<from>.bak (0600) before a migration away from schema from.
// It must run under the configuration lock. A symlink or non-regular file
// at a source or backup path refuses the whole operation.
func ColdBackup(dir string, from int) error {
	suffix := ".v" + strconv.Itoa(from) + ".bak"
	for _, name := range []string{FileName, vault.FileName} {
		src := filepath.Join(dir, name)
		ok, err := platform.RegularFileExists(src)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		b, err := platform.ReadRegularFile(src, vault.MaxFileBytes)
		if err != nil {
			return err
		}
		if err := platform.WritePrivateFile(src+suffix, b); err != nil {
			return err
		}
	}
	return nil
}

// Migrate upgrades doc from schema from to SchemaVersion, taking cold
// backups first. No step runs when from is current.
func Migrate(dir string, doc map[string]any, from int) (map[string]any, error) {
	if from == SchemaVersion {
		return doc, nil
	}
	if from > SchemaVersion || from < 0 {
		return nil, ErrSchemaUnsupported
	}
	if err := ColdBackup(dir, from); err != nil {
		return nil, err
	}
	for n := from; n < SchemaVersion; n++ {
		step, ok := Migrations[n]
		if !ok {
			return nil, ErrSchemaUnsupported
		}
		var err error
		if doc, err = step(doc); err != nil {
			return nil, err
		}
	}
	return doc, nil
}

// NewCred is one credential an adoption creates (stored before the intent).
type NewCred struct {
	Ref  string
	Cred vault.Cred
}
