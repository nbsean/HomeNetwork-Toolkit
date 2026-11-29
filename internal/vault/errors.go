// Package vault owns the v4 secrets.yaml store: a write-only credential
// vault. Values are accepted, validated and written; read interfaces only
// ever expose redacted metadata (type, masked host, salted fingerprint).
// It depends only on the bounded YAML entry in policy, on platform and on
// redact.
package vault

import "errors"

// Field error codes: the closed set shared with internal/intent. An error
// never carries the offending value, only its path and one of these codes.
const (
	CodeRequired   = "required"
	CodeUnknownKey = "unknown_key"
	CodeType       = "type"
	CodeRange      = "range"
	CodeCount      = "count"
	CodePattern    = "pattern"
	CodeEnum       = "enum"
	CodeDuplicate  = "duplicate"
	CodeRefMissing = "ref_missing"
	CodeRefType    = "ref_type"
	CodeSensitive  = "sensitive"
	CodeConflict   = "conflict"
)

// FieldCodes lists the closed field error code set in a stable order.
var FieldCodes = []string{
	CodeRequired, CodeUnknownKey, CodeType, CodeRange, CodeCount, CodePattern,
	CodeEnum, CodeDuplicate, CodeRefMissing, CodeRefType, CodeSensitive, CodeConflict,
}

// FieldError is one validation finding: a JSON-style path and a code.
type FieldError struct {
	Path string `json:"path"`
	Code string `json:"code"`
}

// ValidationErrors is returned when input fails validation.
type ValidationErrors []FieldError

func (v ValidationErrors) Error() string { return "validation failed" }

// Store-level errors (mapped to rpcd error codes by the caller).
var (
	// ErrSchemaUnsupported: the file declares a schema_version this build
	// does not understand; nothing is written.
	ErrSchemaUnsupported = errors.New("schema version unsupported")
	// ErrCorrupt: the file exists but violates the strict format.
	ErrCorrupt = errors.New("secrets file invalid")
	// ErrNotFound: the named reference does not exist.
	ErrNotFound = errors.New("reference not found")
)
