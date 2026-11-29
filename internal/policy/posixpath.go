package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// Python path/serialisation primitives shared by safe-restore and
// create-snapshot. Archive member names are always slash-separated, so the
// posix helpers below mirror posixpath (not filepath) byte for byte.

const (
	manifestMemberName     = ".homenet-manifest.json"
	legacyRestoreMaxBytes  = 2 * 1024 * 1024
	restoreStagePrefix     = ".restore-staging."
	networkReloadTriggerNs = "etc/config/network"
)

var (
	restoreAllowedPrefixes   = []string{"etc/config", "etc/openclash"}
	networkReloadTriggerPath = map[string]bool{
		"etc/config/network":  true,
		"etc/config/wireless": true,
	}
	partialRuntimeRe = regexp.MustCompile(`\.(tmp|restore|prerestore|txnext|txbak)\.[0-9A-Za-z._-]+$`)
)

// pyNormpath mirrors posixpath.normpath: collapse "//", "." and ".."; a single
// leading slash is preserved ("//" keeps both only for a leading double slash).
func pyNormpath(p string) string {
	if p == "" {
		return "."
	}
	initial := 0
	if strings.HasPrefix(p, "/") {
		initial = 1
		if strings.HasPrefix(p, "//") && !strings.HasPrefix(p, "///") {
			initial = 2
		}
	}
	var comps []string
	for _, comp := range strings.Split(p, "/") {
		switch comp {
		case "", ".":
			continue
		case "..":
			if len(comps) > 0 && comps[len(comps)-1] != ".." {
				comps = comps[:len(comps)-1]
			} else if initial == 0 {
				comps = append(comps, "..")
			}
		default:
			comps = append(comps, comp)
		}
	}
	out := strings.Join(comps, "/")
	if initial > 0 {
		return strings.Repeat("/", initial) + out
	}
	if out == "" {
		return "."
	}
	return out
}

// pyPosixDirname mirrors posixpath.dirname (string slicing, never normpath).
func pyPosixDirname(p string) string {
	i := strings.LastIndex(p, "/") + 1
	head, tail := p[:i], p[i:]
	if head != "" && head != strings.Repeat("/", len(head)) {
		head = strings.TrimRight(head, "/")
	}
	_ = tail
	return head
}

// isUnderAllowedPrefix mirrors _is_under_allowed_prefix.
func isUnderAllowedPrefix(rel string) bool {
	norm := pyNormpath(rel)
	if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "/") || strings.HasPrefix(norm, "../") {
		return false
	}
	for _, prefix := range restoreAllowedPrefixes {
		if norm == prefix || strings.HasPrefix(norm, prefix+"/") {
			return true
		}
	}
	return false
}

// isExcludedRuntimePath mirrors _is_excluded_runtime_path.
func isExcludedRuntimePath(rel string) bool {
	norm := pyNormpath(rel)
	parts := strings.Split(norm, "/")
	base := ""
	if len(parts) > 0 {
		base = parts[len(parts)-1]
	}
	if base == "cache.db" {
		return true
	}
	for _, p := range parts {
		if p == ".staging" {
			return true
		}
	}
	if strings.HasPrefix(base, restoreStagePrefix) {
		return true
	}
	return partialRuntimeRe.MatchString(base)
}

// symlinkTargetUnderPrefix mirrors _symlink_target_under_prefix: it returns the
// normalised target on success and the Python error message on failure.
func symlinkTargetUnderPrefix(memberRel, linkname string) (string, bool, string) {
	if linkname == "" {
		return "", false, "空符号链接目标"
	}
	var normTarget string
	if strings.HasPrefix(linkname, "/") {
		normTarget = strings.TrimLeft(pyNormpath(linkname), "/")
	} else {
		parent := pyPosixDirname(pyNormpath(memberRel))
		if parent != "" {
			normTarget = pyNormpath(parent + "/" + linkname)
		} else {
			normTarget = pyNormpath(linkname)
		}
	}
	if !isUnderAllowedPrefix(normTarget) {
		return "", false, fmt.Sprintf("符号链接目标超出恢复白名单: %s -> %s", memberRel, linkname)
	}
	return normTarget, true, ""
}

// pyRealpath mirrors os.path.realpath: resolve symlinks in the existing prefix
// and normalise the remainder lexically.
func pyRealpath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	return realpathClean(abs)
}

func realpathClean(abs string) string {
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	if _, err := os.Lstat(abs); err == nil {
		return abs
	}
	dir := filepath.Dir(abs)
	if dir == abs {
		return abs
	}
	return filepath.Join(realpathClean(dir), filepath.Base(abs))
}

// pyCommonpathContains reports os.path.commonpath([root, child]) == root.
func pyCommonpathContains(root, child string) bool {
	rel, err := filepath.Rel(root, child)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// pyRelSlash mirrors os.path.relpath(...).replace(os.sep, "/").
func pyRelSlash(root, target string) (string, error) {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return "", err
	}
	return filepath.ToSlash(rel), nil
}

// existingAncestor mirrors _existing_ancestor.
func existingAncestor(path string) string {
	cur, err := filepath.Abs(path)
	if err != nil {
		cur = path
	}
	for cur != "" && !lexists(cur) {
		nxt := filepath.Dir(cur)
		if nxt == cur {
			break
		}
		cur = nxt
	}
	if cur == "" {
		cur, _ = filepath.Abs(".")
	}
	return cur
}

// assertNoEscapingParentSymlink mirrors _assert_no_escaping_parent_symlink.
func assertNoEscapingParentSymlink(realRoot, relPath string) error {
	norm := pyNormpath(relPath)
	parts := strings.Split(norm, "/")
	if len(parts) > 0 {
		parts = parts[:len(parts)-1]
	}
	cur := realRoot
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if err != nil || st.Mode()&os.ModeSymlink == 0 {
			continue
		}
		resolved := pyRealpath(cur)
		if !pyCommonpathContains(realRoot, resolved) {
			return fmt.Errorf("拒绝通过逃逸根路径的现有符号链接写入: %s -> %s", cur, resolved)
		}
		relRes, rerr := pyRelSlash(realRoot, resolved)
		if rerr != nil {
			return fmt.Errorf("拒绝通过越界现有符号链接写入: %s -> %s", cur, resolved)
		}
		if !isUnderAllowedPrefix(relRes) {
			return fmt.Errorf("拒绝通过越界现有符号链接写入: %s -> %s", cur, relRes)
		}
	}
	return nil
}

// cleanPartialFilesInDir mirrors _clean_partial_files_in_dir.
func cleanPartialFilesInDir(dirPath string) {
	st, err := os.Lstat(dirPath)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return
	}
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !partialRuntimeRe.MatchString(entry.Name()) {
			continue
		}
		if entry.IsDir() {
			continue
		}
		_ = os.Remove(filepath.Join(dirPath, entry.Name()))
	}
}

// orderedJSONObject preserves JSON member order (Python dict insertion order),
// which decides which validation error is reported first.
type orderedJSONObject struct {
	keys []string
	vals map[string]json.RawMessage
}

func (o orderedJSONObject) has(key string) bool {
	_, ok := o.vals[key]
	return ok
}

func (o orderedJSONObject) raw(key string) (json.RawMessage, bool) {
	v, ok := o.vals[key]
	return v, ok
}

// JSON container delimiters as named constants (each pair is balanced on one
// line so brace-counting line meters stay exact).
const (
	jsonObjectOpen, jsonObjectClose json.Delim = '{', '}'
	jsonArrayOpen, jsonArrayClose   json.Delim = '[', ']'
)

// openJSONContainer returns a UseNumber decoder positioned after the opening
// delimiter want; notMsg is the error text when the first token differs.
func openJSONContainer(data []byte, want json.Delim, notMsg string) (*json.Decoder, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != want {
		return nil, fmt.Errorf("%s", notMsg)
	}
	return dec, nil
}

func parseOrderedJSONObject(data []byte) (orderedJSONObject, error) {
	obj := orderedJSONObject{vals: map[string]json.RawMessage{}}
	dec, err := openJSONContainer(data, jsonObjectOpen, "expected object")
	if err != nil {
		return obj, err
	}
	for dec.More() {
		if err := readOrderedMember(dec, &obj); err != nil {
			return obj, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return obj, err
	}
	return obj, nil
}

// readOrderedMember reads one "key": value pair; a repeated key keeps its
// first position and takes the last value (Python dict semantics).
func readOrderedMember(dec *json.Decoder, obj *orderedJSONObject) error {
	keyTok, err := dec.Token()
	if err != nil {
		return err
	}
	key, ok := keyTok.(string)
	if !ok {
		return fmt.Errorf("expected key")
	}
	var val json.RawMessage
	if err := dec.Decode(&val); err != nil {
		return err
	}
	if _, seen := obj.vals[key]; !seen {
		obj.keys = append(obj.keys, key)
	}
	obj.vals[key] = val
	return nil
}

func parseOrderedJSONArray(data []byte) ([]json.RawMessage, error) {
	dec, err := openJSONContainer(data, jsonArrayOpen, "expected array")
	if err != nil {
		return nil, err
	}
	var out []json.RawMessage
	for dec.More() {
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		out = append(out, val)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return out, nil
}

// pyJSONScalarEqualsOne mirrors Python's `value != 1` for JSON scalars: JSON
// true == 1 in Python, JSON false/strings/null/objects do not.
func pyJSONScalarEqualsOne(raw json.RawMessage) bool {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case json.Number:
		f, err := x.Float64()
		return err == nil && f == 1
	case float64:
		return x == 1
	}
	return false
}

func rawJSONString(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func rawJSONIsArray(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '['
}

func rawJSONIsObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func rawJSONIsNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

// hostHasStatvfs mirrors Python's `hasattr(os, "statvfs")`: the engine targets
// OpenWrt/Linux, where platform.Statfs is implemented.
func hostHasStatvfs() bool {
	return runtime.GOOS == "linux"
}

// pyStrOfRaw renders an arbitrary JSON value the way Python's f-string does
// (used by the "清单包含未知条目类型" message).
func pyStrOfRaw(raw json.RawMessage) string {
	if raw == nil {
		return "None"
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return string(raw)
	}
	switch x := v.(type) {
	case nil:
		return "None"
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	default:
		return strings.TrimSpace(string(raw))
	}
}
