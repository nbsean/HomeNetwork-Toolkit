package policy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"io"
	"os"
	"path/filepath"
)

// File helpers shared by the render/staging commands; they mirror the Python
// engine's atomic 0600 write discipline (exclusive create, never create-wide
// then chmod).

// SHA256Bytes identifies in-memory data using the same encoding as SHA256File.
func SHA256Bytes(data []byte) string {
	return platform.SHA256Hex(data)
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", os.Getpid())
	}
	return hex.EncodeToString(b)
}

func ensureParent(path string) error {
	parent := filepath.Dir(path)
	if parent == "" || parent == "." {
		return nil
	}
	return os.MkdirAll(parent, 0o755)
}

// createPrivateTempFD mirrors _create_private_temp_fd: exclusive 0600 temp
// file inside the target directory.
func createPrivateTempFD(targetPath, suffix string) (string, *os.File, error) {
	abs, err := filepath.Abs(targetPath)
	if err != nil {
		return "", nil, err
	}
	parent := filepath.Dir(abs)
	base := filepath.Base(abs)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", nil, err
	}
	pid := os.Getpid()
	for i := 0; i < 16; i++ {
		cand := filepath.Join(parent, fmt.Sprintf(".%s.%s.%d.%s", base, suffix, pid, randHex(6)))
		f, err := fsOpenFile(cand, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return cand, f, nil
		}
		if !os.IsExist(err) {
			return "", nil, err
		}
	}
	return "", nil, fmt.Errorf("无法为 %s 创建排他临时文件（%s）", targetPath, suffix)
}

// WritePrivateTempText mirrors _write_private_temp_text.
func WritePrivateTempText(targetPath, content, suffix string) (string, error) {
	tmpPath, f, err := createPrivateTempFD(targetPath, suffix)
	if err != nil {
		return "", err
	}
	cleanup := func() {
		f.Close()
		fsRemove(tmpPath)
	}
	if _, err := fsWrite(f, []byte(content)); err != nil {
		cleanup()
		return "", err
	}
	if err := fsSync(f); err != nil {
		cleanup()
		return "", err
	}
	if err := f.Close(); err != nil {
		fsRemove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

// AtomicWriteText mirrors _atomic_write_text.
func AtomicWriteText(path, text string, mode os.FileMode) error {
	if err := ensureParent(path); err != nil {
		return err
	}
	tmp, err := WritePrivateTempText(path, text, "tmp")
	if err != nil {
		return err
	}
	defer fsRemove(tmp)
	if err := fsChmod(tmp, mode); err != nil {
		return err
	}
	if err := fsRename(tmp, path); err != nil {
		return err
	}
	return fsChmod(path, mode)
}

// SHA256File mirrors _sha256_file (lowercase hex).
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 65536)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
