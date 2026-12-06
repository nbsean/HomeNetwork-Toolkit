// Package compiler is the v4 policy compiler: intent.json + the credential
// vault + the packaged skeleton -> one OpenClash config. It owns the 1->N
// group expansion, the invariant checks I-1..I-5 (the generated text is
// re-parsed through the bounded YAML entry before a Validated value can
// exist), the C1-C10 rule order, the v4 staging area with its read-only
// generation queries, and the audit_v4 / render_report payloads. It never
// writes to process streams and never logs a credential.
package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Version is the compiler version recorded in every generation.
const Version = "v4.0.0"

// ConfigName is the v4 OpenClash config file name.
const ConfigName = "HomeNet-v4.yaml"

// SkeletonName is the packaged skeleton inside <share>/openclash.
const SkeletonName = "HomeNet-v4.skeleton.yaml"

// Mode kinds (ruling A3, fail-closed).
const (
	ModeUnmanaged = "unmanaged" // intent.json absent: not managed by HomeNet yet (adopt or create)
	ModeV4        = "v4"        // intent.json present and valid
	ModeInvalid   = "invalid"   // present but unreadable, invalid or newer schema
)

// Mode is the result of the mode decision.
type Mode struct {
	Kind          string
	Intent        intent.Loaded
	Vault         *vault.Store
	IntentSHA256  string
	SecretsSHA256 string
	Errors        vault.ValidationErrors
}

// V4 reports the v4 mode.
func (m Mode) V4() bool { return m.Kind == ModeV4 }

// ErrInvalidIntent is returned by entry points that refuse an invalid intent.
var ErrInvalidIntent = errors.New("intent.json invalid")

// DetectMode decides the mode from dir ($HOMENET_ETC) with zero writes.
// A missing intent.json is unmanaged whatever else is in dir. Anything else that
// is not a fully valid intent (corrupt JSON, schema errors, schema_version
// above this build, an unreadable vault) is ModeInvalid: callers must
// refuse to run sync/apply.
func DetectMode(dir string) Mode {
	ok, err := platform.RegularFileExists(intent.Path(dir))
	if err == nil && !ok {
		return Mode{Kind: ModeUnmanaged}
	}
	bad := func(path, code string) Mode {
		return Mode{Kind: ModeInvalid, Errors: vault.ValidationErrors{{Path: path, Code: code}}}
	}
	if err != nil {
		return bad("intent", vault.CodeType)
	}
	st, err := vault.Load(dir)
	if err != nil {
		return bad("secrets", vault.CodeType)
	}
	l, err := intent.Load(dir, st)
	switch {
	case errors.Is(err, intent.ErrSchemaUnsupported):
		return bad("schema_version", vault.CodeRange)
	case err != nil:
		return bad("intent", vault.CodeType)
	case !l.Present:
		return Mode{Kind: ModeUnmanaged}
	case !l.Valid:
		return Mode{Kind: ModeInvalid, Intent: l, Errors: l.Errors}
	}
	return Mode{Kind: ModeV4, Intent: l, Vault: st, IntentSHA256: l.SHA256, SecretsSHA256: fileSHA(vault.Path(dir))}
}

// fileSHA is the hex sha256 of a regular file, "" when absent.
func fileSHA(path string) string {
	b, err := platform.ReadRegularFile(path, vault.MaxFileBytes)
	if err != nil {
		return ""
	}
	return sha256Hex(b)
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// SkeletonPath is the packaged skeleton location.
func SkeletonPath() string {
	return filepath.Join(platform.ShareDir(), "openclash", SkeletonName)
}

// LoadSkeleton reads the skeleton (bounded, regular file only).
func LoadSkeleton(path string) ([]byte, error) {
	b, err := platform.ReadRegularFile(path, 256<<10)
	if os.IsNotExist(err) {
		return nil, errors.New("skeleton missing")
	}
	return b, err
}

// ConfigPath is the v4 target inside the OpenClash config directory.
func ConfigPath(configDir string) string { return filepath.Join(configDir, ConfigName) }
