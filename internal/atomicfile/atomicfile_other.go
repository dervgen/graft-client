//go:build !unix

package atomicfile

import (
	"fmt"
	"io"
	"os"
)

// SyncDir is a no-op stub on non-Unix platforms.
func SyncDir(string) error { return nil }

// ReadFileNoFollow checks Lstat and regular-file mode on non-Unix platforms.
func ReadFileNoFollow(target string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(target)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is mode %s", ErrNonRegularFile, target, info.Mode())
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrFileTooLarge, target, maxBytes)
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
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

// DirLock is a no-op stub on non-Unix platforms.
type DirLock struct{}

// AcquireDirLock is a no-op stub on non-Unix platforms.
func AcquireDirLock(string) (*DirLock, error) { return &DirLock{}, nil }

// Close is a no-op stub on non-Unix platforms.
func (l *DirLock) Close() error { return nil }
