//go:build unix

package atomicfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// SyncDir fsyncs dir so renamed/linked directory entries survive sudden power loss.
func SyncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		// Virtual filesystems (e.g. tmpfs/overlay variants) may return EINVAL on directory fsync.
		if errors.Is(syncErr, syscall.EINVAL) {
			return nil
		}
		return syncErr
	}
	return closeErr
}

// ReadFileNoFollow opens target with O_NOFOLLOW|O_NONBLOCK, verifies it is a regular file, and reads its contents.
// Passing maxBytes > 0 rejects files larger than maxBytes without buffering them fully into memory.
func ReadFileNoFollow(target string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: symlink refused at %q", ErrNonRegularFile, target)
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is mode %s", ErrNonRegularFile, target, info.Mode())
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrFileTooLarge, target, maxBytes)
	}
	if maxBytes > 0 {
		data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrFileTooLarge, target, maxBytes)
		}
		return data, nil
	}
	return io.ReadAll(f)
}

// DirLock holds an exclusive non-blocking flock on a lock file inside a data directory.
type DirLock struct {
	file *os.File
}

// AcquireDirLock acquires an exclusive non-blocking advisory lock at lockPath.
func AcquireDirLock(lockPath string) (*DirLock, error) {
	dir := filepath.Dir(lockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("atomicfile: mkdir lock dir %q: %w", dir, err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("atomicfile: open lock file %q: %w", lockPath, err)
	}
	info, statErr := f.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		if statErr != nil {
			return nil, fmt.Errorf("atomicfile: stat lock file %q: %w", lockPath, statErr)
		}
		return nil, fmt.Errorf("atomicfile: lock file %q is not a regular file", lockPath)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w: %s", ErrAlreadyLocked, lockPath)
		}
		return nil, fmt.Errorf("atomicfile: flock %q: %w", lockPath, err)
	}
	return &DirLock{file: f}, nil
}

// Close releases the advisory lock and closes the underlying file descriptor.
func (l *DirLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return f.Close()
}
