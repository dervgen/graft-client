// Package atomicfile provides durable, symlink-safe atomic file persistence,
// directory fsync, and single-instance advisory directory locking (flock on Unix).
package atomicfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrAlreadyLocked indicates another process already holds the advisory directory lock.
var ErrAlreadyLocked = errors.New("atomicfile: directory lock already held by another process")

// ErrNonRegularFile indicates a persisted state path resolved to a non-regular file (e.g. symlink or FIFO).
var ErrNonRegularFile = errors.New("atomicfile: expected regular file")

// ErrFileTooLarge indicates a persisted state file exceeded the caller-supplied maximum size.
var ErrFileTooLarge = errors.New("atomicfile: file exceeds max size")

// WriteFile0600 atomically writes data to target with 0600 file permissions inside a 0700 parent dir,
// fsyncing both the temp file and its parent directory after rename.
func WriteFile0600(target string, data []byte) error {
	return WriteFile(target, data, 0o700, 0o600)
}

// WriteFile atomically writes data to target (creating the parent directory with dirPerm if absent),
// setting filePerm, fsyncing the temp file, renaming into place, and fsyncing the parent directory.
func WriteFile(target string, data []byte, dirPerm, filePerm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("atomicfile: mkdir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".graft-atomic-*.tmp")
	if err != nil {
		return fmt.Errorf("atomicfile: create temp in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("atomicfile: write temp %q: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("atomicfile: sync temp %q: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("atomicfile: close temp %q: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, filePerm); err != nil {
		return fmt.Errorf("atomicfile: chmod temp %q: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("atomicfile: rename %q -> %q: %w", tmpName, target, err)
	}
	cleanup = false
	if err := SyncDir(dir); err != nil {
		return fmt.Errorf("atomicfile: sync dir %q: %w", dir, err)
	}
	return nil
}

// ErrEmptyStateFile returns a structured error when an existing persisted state file is empty or whitespace-only.
func ErrEmptyStateFile(path string) error {
	return fmt.Errorf("state file %q exists but is empty or truncated; refusing to overwrite (restore from backup or remove explicitly)", path)
}
