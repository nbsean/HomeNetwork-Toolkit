package platform

import "errors"

// ErrLocked reports that another holder owns the lock (EWOULDBLOCK).
var ErrLocked = errors.New("lock is held by another process")

// Lock is the frozen blueprint §2.5 signature.
type Lock interface {
	TryLock(path string) (release func(), err error)
}

// FlockLocker implements Lock with the shared flock(2) implementation used
// by TryLockFile (one locking code path).
type FlockLocker struct{}

// TryLock takes LOCK_EX|LOCK_NB on path; release closes the descriptor.
func (FlockLocker) TryLock(path string) (func(), error) {
	f, err := TryLockFile(path)
	if err != nil {
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
