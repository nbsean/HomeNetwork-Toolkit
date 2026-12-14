package vault

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// File layout (v4):
//
//	schema_version: 1
//	meta:
//	  salt: "<base64 of 32 random bytes>"
//	refs:
//	  <ref>:
//	    type: "<type>"
//	    updated_at: "<UTC RFC 3339>"
//	    value: "<scalar>"          # url, token, domain_list
//	    fields:                     # node, pem_pair, endpoint, inbound_cred
//	      <key>: "<scalar>"
//
// Every scalar is written as a JSON double-quoted string (never through a
// YAML marshaller) and read back through the bounded YAML entry with zero
// aliases and a closed key set.

const (
	// FileName is the store file inside the configuration directory.
	FileName = "secrets.yaml"
	// SchemaVersion is the only store schema this build writes.
	SchemaVersion = 1
	// MaxFileBytes caps the store size on read and write.
	MaxFileBytes = 256 << 10
	saltBytes    = 32
)

// Store is the in-memory vault. The zero value (via New) is an empty store.
type Store struct {
	Present bool
	salt    []byte
	refs    map[string]Cred
}

// Meta is the redacted, read-only view of one credential. It never carries
// the value or any field content.
type Meta struct {
	Ref         string   `json:"ref"`
	Type        string   `json:"type"`
	Configured  bool     `json:"configured"`
	HostMasked  *string  `json:"host_masked"`
	Fingerprint string   `json:"fingerprint"`
	UpdatedAt   string   `json:"updated_at"`
	InUseBy     []string `json:"in_use_by"`
}

// New returns an empty store.
func New() *Store { return &Store{refs: map[string]Cred{}} }

// Path is the store path inside dir.
func Path(dir string) string { return filepath.Join(dir, FileName) }

// Load reads the store from dir. A missing file is an empty, not-present
// store. A symlink, an oversized file or any format violation is ErrCorrupt;
// a newer schema_version is ErrSchemaUnsupported.
func Load(dir string) (*Store, error) {
	s, _, err := LoadWithDigest(dir, false)
	return s, err
}

// LoadWithDigest optionally hashes the same bounded bytes used for parsing.
func LoadWithDigest(dir string, hash bool) (*Store, string, error) {
	b, err := platform.ReadRegularFile(Path(dir), MaxFileBytes)
	if os.IsNotExist(err) {
		return New(), "", nil
	}
	if err != nil {
		return nil, "", ErrCorrupt
	}
	s, err := Decode(b)
	if err != nil {
		return nil, "", err
	}
	s.Present = true
	var digest string
	if hash {
		sum := sha256.Sum256(b)
		digest = hex.EncodeToString(sum[:])
	}
	return s, digest, nil
}

// Decode parses store bytes strictly.
func Decode(b []byte) (*Store, error) {
	root, err := policy.ParseBoundedYAML(b, MaxFileBytes, 0)
	if err != nil || root.Kind != policy.YMap {
		return nil, ErrCorrupt
	}
	s := New()
	var sawVersion, sawMeta bool
	for i, k := range root.Keys {
		v := root.Vals[i]
		switch k {
		case "schema_version":
			if err := checkSchema(v); err != nil {
				return nil, err
			}
			sawVersion = true
		case "meta":
			if s.salt, err = decodeMeta(v); err != nil {
				return nil, err
			}
			sawMeta = true
		case "refs":
			if err := s.decodeRefs(v); err != nil {
				return nil, err
			}
		default:
			return nil, ErrCorrupt
		}
	}
	if !sawVersion || !sawMeta {
		return nil, ErrCorrupt
	}
	return s, nil
}

func checkSchema(v *policy.BoundedNode) error {
	if v.Kind != policy.YScalar || v.Tag != "!!int" {
		return ErrCorrupt
	}
	n, err := strconv.Atoi(v.Value)
	switch {
	case err != nil || n < 1:
		return ErrCorrupt
	case n > SchemaVersion:
		return ErrSchemaUnsupported
	}
	return nil
}

func decodeMeta(v *policy.BoundedNode) ([]byte, error) {
	if v.Kind != policy.YMap || len(v.Keys) != 1 || v.Keys[0] != "salt" {
		return nil, ErrCorrupt
	}
	raw, ok := strScalar(v.Vals[0])
	if !ok {
		return nil, ErrCorrupt
	}
	salt, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(salt) != saltBytes {
		return nil, ErrCorrupt
	}
	return salt, nil
}

func strScalar(v *policy.BoundedNode) (string, bool) {
	if v == nil || v.Kind != policy.YScalar || v.Tag != "!!str" {
		return "", false
	}
	return v.Value, true
}

func (s *Store) decodeRefs(v *policy.BoundedNode) error {
	if v.Kind == policy.YScalar && v.Tag == "!!null" {
		return nil
	}
	if v.Kind != policy.YMap {
		return ErrCorrupt
	}
	for i, ref := range v.Keys {
		if !RefRE.MatchString(ref) {
			return ErrCorrupt
		}
		c, err := decodeCred(v.Vals[i])
		if err != nil {
			return err
		}
		s.refs[ref] = c
	}
	return nil
}

func decodeCred(v *policy.BoundedNode) (Cred, error) {
	var c Cred
	if v.Kind != policy.YMap {
		return c, ErrCorrupt
	}
	var hasValue, hasFields bool
	for i, k := range v.Keys {
		val := v.Vals[i]
		var ok bool
		switch k {
		case "type":
			c.Type, ok = strScalar(val)
		case "updated_at":
			c.UpdatedAt, ok = strScalar(val)
		case "value":
			c.Value, ok = strScalar(val)
			hasValue = true
		case "fields":
			c.Fields, ok = decodeFields(val)
			hasFields = true
		}
		if !ok {
			return c, ErrCorrupt
		}
	}
	if !knownType(c.Type) || usesFields(c.Type) != hasFields || hasValue == hasFields {
		return c, ErrCorrupt
	}
	return c, nil
}

func decodeFields(v *policy.BoundedNode) (map[string]string, bool) {
	if v.Kind != policy.YMap || len(v.Keys) > maxCredFields {
		return nil, false
	}
	out := map[string]string{}
	for i, k := range v.Keys {
		s, ok := strScalar(v.Vals[i])
		if !ok || !reFieldKey.MatchString(k) {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

func knownType(t string) bool {
	for _, x := range Types {
		if x == t {
			return true
		}
	}
	return false
}

// TypeOf reports the stored type of ref.
func (s *Store) TypeOf(ref string) (string, bool) {
	c, ok := s.refs[ref]
	return c.Type, ok
}

// Cred returns a copy of the stored credential for in-process consumers
// (the v4 compiler writes it only into the generated config). It is never
// exposed through any RPC or log path.
func (s *Store) Cred(ref string) (Cred, bool) {
	c, ok := s.refs[ref]
	if !ok {
		return Cred{}, false
	}
	f := make(map[string]string, len(c.Fields))
	for k, v := range c.Fields {
		f[k] = v
	}
	c.Fields = f
	return c, true
}

// Refs returns the stored reference names in sorted order.
func (s *Store) Refs() []string {
	out := make([]string, 0, len(s.refs))
	for k := range s.refs {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Len is the number of stored credentials.
func (s *Store) Len() int { return len(s.refs) }

// PutIfChanged keeps the timestamp of an identical, already validated
// credential. Never compare the shortened public fingerprint for equality.
func (s *Store) PutIfChanged(ref string, c Cred, stamp string) error {
	old, ok := s.refs[ref]
	if ok && old.UpdatedAt != "" && old.Type == c.Type && old.Value == c.Value && maps.Equal(old.Fields, c.Fields) {
		return nil
	}
	return s.Put(ref, c, stamp)
}

// Put stores c under ref with updatedAt, creating the salt on first write.
func (s *Store) Put(ref string, c Cred, updatedAt string) error {
	if !RefRE.MatchString(ref) || !knownType(c.Type) {
		return errors.New("invalid credential")
	}
	if len(s.salt) == 0 {
		s.salt = make([]byte, saltBytes)
		if _, err := rand.Read(s.salt); err != nil {
			return err
		}
	}
	c.UpdatedAt = updatedAt
	s.refs[ref] = c
	return nil
}

// Delete removes ref; ErrNotFound when absent.
func (s *Store) Delete(ref string) error {
	if _, ok := s.refs[ref]; !ok {
		return ErrNotFound
	}
	delete(s.refs, ref)
	return nil
}

// fingerprint is HMAC-SHA256(salt, normalized value), first 8 hex digits.
func (s *Store) fingerprint(c Cred) string {
	m := hmac.New(sha256.New, s.salt)
	m.Write([]byte(c.Type))
	m.Write([]byte{0})
	if usesFields(c.Type) {
		for _, k := range sortedKeys(c.Fields) {
			m.Write([]byte(k + "\x00" + c.Fields[k] + "\x00"))
		}
	} else {
		m.Write([]byte(c.Value))
	}
	return hex.EncodeToString(m.Sum(nil))[:8]
}

// MetaOf returns the redacted metadata of one ref.
func (s *Store) MetaOf(ref string, inUse []string) (Meta, bool) {
	c, ok := s.refs[ref]
	if !ok {
		return Meta{}, false
	}
	m := Meta{Ref: ref, Type: c.Type, Configured: true, Fingerprint: s.fingerprint(c), UpdatedAt: c.UpdatedAt, InUseBy: inUse}
	if h := MaskHost(HostOf(c)); h != "" {
		m.HostMasked = &h
	}
	if m.InUseBy == nil {
		m.InUseBy = []string{}
	}
	return m, true
}

// MetaList returns every credential's metadata, sorted by ref. inUse maps a
// ref to the intent paths that reference it.
func (s *Store) MetaList(inUse map[string][]string) []Meta {
	out := []Meta{}
	for _, ref := range s.Refs() {
		m, _ := s.MetaOf(ref, inUse[ref])
		out = append(out, m)
	}
	return out
}

// quote renders a JSON double-quoted scalar (valid YAML double-quoted).
func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// Encode serializes the store in the fixed layout.
func (s *Store) Encode() ([]byte, error) {
	var b strings.Builder
	b.WriteString("schema_version: 1\nmeta:\n  salt: " + quote(base64.StdEncoding.EncodeToString(s.salt)) + "\n")
	if len(s.refs) == 0 {
		b.WriteString("refs: {}\n")
	} else {
		b.WriteString("refs:\n")
	}
	for _, ref := range s.Refs() {
		c := s.refs[ref]
		b.WriteString("  " + ref + ":\n    type: " + quote(c.Type) + "\n    updated_at: " + quote(c.UpdatedAt) + "\n")
		if !usesFields(c.Type) {
			b.WriteString("    value: " + quote(c.Value) + "\n")
			continue
		}
		b.WriteString("    fields:\n")
		for _, k := range sortedKeys(c.Fields) {
			b.WriteString("      " + k + ": " + quote(c.Fields[k]) + "\n")
		}
	}
	if b.Len() > MaxFileBytes {
		return nil, ValidationErrors{{Path: "secrets", Code: CodeRange}}
	}
	return []byte(b.String()), nil
}

// Save writes the store atomically (0600) into dir, which must exist.
func Save(dir string, s *Store) error {
	if len(s.salt) == 0 {
		s.salt = make([]byte, saltBytes)
		if _, err := rand.Read(s.salt); err != nil {
			return err
		}
	}
	b, err := s.Encode()
	if err != nil {
		return err
	}
	return platform.WritePrivateIfChanged(Path(dir), b)
}
