package txn

import (
	"errors"
	"os"
	"sync"
)

// tempRegistry tracks the private temp directories an Engine creates
// (today only the core precheck dir, homenet-precheck.*), so that the CLI
// signal path, which exits from the signal goroutine without running the
// creator's defers, can still remove them (known difference #8, PR-G4 C3).
type tempRegistry struct {
	mu     sync.Mutex
	dirs   map[string]struct{}
	closed bool // CleanupTemps ran: no new temp dir may be created
}

var errTempsClosed = errors.New("temp registry closed (process is exiting)")

// newTempDir creates a temp dir, lets fill populate it and registers it,
// all under the registry lock, so CleanupTemps either sees the finished dir
// or runs before it exists (then creation is refused). The caller must hand
// the dir back with releaseTemp.
func (e *Engine) newTempDir(pattern string, fill func(dir string)) (string, error) {
	r := &e.temps
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return "", errTempsClosed
	}
	dir, err := os.MkdirTemp("", pattern)
	if err != nil {
		return "", err
	}
	if fill != nil {
		fill(dir)
	}
	if r.dirs == nil {
		r.dirs = map[string]struct{}{}
	}
	r.dirs[dir] = struct{}{}
	return dir, nil
}

// releaseTemp removes a dir created by newTempDir and unregisters it.
func (e *Engine) releaseTemp(dir string) {
	r := &e.temps
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = os.RemoveAll(dir)
	delete(r.dirs, dir)
}

// CleanupTemps removes every registered temp dir and refuses new ones. It is
// called by the CLI signal path right before it prints "已清理临时文件并中止"
// and exits 130/143. Safe on a nil Engine and safe to call more than once.
func (e *Engine) CleanupTemps() {
	if e == nil {
		return
	}
	r := &e.temps
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	for dir := range r.dirs {
		_ = os.RemoveAll(dir)
		delete(r.dirs, dir)
	}
}
