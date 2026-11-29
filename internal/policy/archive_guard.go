package policy

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Decompression-bomb limits shared by every restore path (PR-G4, ruling
// C4-a.2: moved down from internal/txn so the native restore guard and
// `__engine safe-restore` use one implementation; policy must not import
// txn). They are deliberately not configurable through the environment.
const (
	// MaxRestoreDecompressedBytes caps the decompressed tar stream (headers,
	// payload and padding as produced by the decompressor), counted on every
	// Read.
	MaxRestoreDecompressedBytes = 64 << 20
	// MaxRestoreMembers caps tar entries of every type.
	MaxRestoreMembers = 4096
)

var (
	errBombBytes = errors.New("decompressed size limit")
	reSidecarSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// limitCounter counts real decompressed bytes and aborts as soon as the
// running total exceeds max (never trusting tar header sizes).
type limitCounter struct {
	r     io.Reader
	n     int64
	max   int64
	tripd bool
}

func (c *limitCounter) Read(p []byte) (int, error) {
	if c.tripd {
		return 0, errBombBytes
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.max {
		c.tripd = true
		return n, errBombBytes
	}
	return n, err
}

// GuardStats reports what GuardStream consumed.
type GuardStats struct {
	Decompressed int64
	Members      int
}

// GuardStream streams the raw archive once: sha256 of the raw bytes, gzip ->
// counter -> tar, every member drained. Any limit, gzip/tar error or sha
// mismatch is a rejection (fail-closed). "" = pass.
func GuardStream(raw io.Reader, expectedSHA string, maxBytes int64, maxMembers int) (GuardStats, string) {
	h := sha256.New()
	tee := io.TeeReader(raw, h)
	var st GuardStats
	gz, err := gzip.NewReader(tee)
	if err != nil {
		return st, "gzip 解压失败"
	}
	cnt := &limitCounter{r: gz, max: maxBytes}
	defer func() { st.Decompressed = cnt.n }()
	tr := tar.NewReader(cnt)
	for {
		_, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return st, guardReason(err, "tar 归档损坏或截断")
		}
		st.Members++
		if st.Members > maxMembers {
			return st, fmt.Sprintf("成员数超过上限 %d（MaxRestoreMembers）", maxMembers)
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return st, guardReason(err, "tar 成员数据与头部 size 不一致或截断")
		}
	}
	if _, err := io.Copy(io.Discard, cnt); err != nil {
		return st, guardReason(err, "gzip 尾部数据损坏")
	}
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return st, "读取归档失败"
	}
	if hex.EncodeToString(h.Sum(nil)) != expectedSHA {
		return st, "归档 SHA256 与 .sha256 校验文件不一致（可能已被替换或篡改）"
	}
	return st, ""
}

func guardReason(err error, fallback string) string {
	if errors.Is(err, errBombBytes) {
		return bombBytesReason()
	}
	return fallback
}

func bombBytesReason() string {
	return fmt.Sprintf("解压后总字节数超过上限 %d MiB（MaxRestoreDecompressedBytes）", MaxRestoreDecompressedBytes>>20)
}

// errBombMembers is the safe-restore member-count rejection (more than
// MaxRestoreMembers tar entries in the listing pass).
var errBombMembers = fmt.Errorf("成员数超过上限 %d（MaxRestoreMembers）", MaxRestoreMembers)

// bombError maps the counter sentinel to the user-facing limit text used in
// safe-restore error lines; other errors pass through unchanged.
func bombError(err error) error {
	if errors.Is(err, errBombBytes) {
		return errors.New(bombBytesReason())
	}
	return err
}

// ReadSidecarSHA reads the first field of a .sha256 sidecar (lower-cased) and
// reports whether it is a well-formed hex digest.
func ReadSidecarSHA(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return "", false
	}
	s := strings.ToLower(f[0])
	return s, reSidecarSHA.MatchString(s)
}
