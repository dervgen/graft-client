package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFile0600AndReadFileNoFollow(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	target := filepath.Join(dir, "sample.json")

	if err := WriteFile0600(target, []byte("{\"ok\":true}\n")); err != nil {
		t.Fatalf("WriteFile0600: %v", err)
	}
	data, err := ReadFileNoFollow(target, 1024)
	if err != nil {
		t.Fatalf("ReadFileNoFollow: %v", err)
	}
	if string(data) != "{\"ok\":true}\n" {
		t.Fatalf("unexpected contents: %q", string(data))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected file mode 0600, got %o", perm)
		}
		dInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if perm := dInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("expected dir mode 0700, got %o", perm)
		}
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadFileNoFollow(link, 1024); !errors.Is(err, ErrNonRegularFile) {
			t.Fatalf("expected ErrNonRegularFile for symlink, got %v", err)
		}
	}
	if _, err := ReadFileNoFollow(target, 4); err == nil {
		t.Fatal("expected maxBytes overflow error")
	}
}

func TestAcquireDirLockExclusive(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX flock")
	}
	lockPath := filepath.Join(t.TempDir(), "state", "graft.lock")
	l1, err := AcquireDirLock(lockPath)
	if err != nil {
		t.Fatalf("first AcquireDirLock: %v", err)
	}
	if _, err := AcquireDirLock(lockPath); !errors.Is(err, ErrAlreadyLocked) {
		_ = l1.Close()
		t.Fatalf("expected ErrAlreadyLocked for second handle, got %v", err)
	}
	if err := l1.Close(); err != nil {
		t.Fatalf("close l1: %v", err)
	}
	l2, err := AcquireDirLock(lockPath)
	if err != nil {
		t.Fatalf("re-acquire after release: %v", err)
	}
	_ = l2.Close()
}
