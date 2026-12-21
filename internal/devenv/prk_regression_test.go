package devenv

import (
	"strings"
	"testing"
)

func TestPRK_TarManifestRejectsSymlinkTraversalAndChains(t *testing.T) {
	// 1. Entry traversing a preceding symlink must fail pre-extract.
	traversal := strings.Join([]string{
		"lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/sub -> ..",
		"-rw-r--r-- 0/0 4 2026-01-01 00:00 pkg/sub/evil.txt",
	}, "\n")
	if err := inspectTarXzVerboseManifest(traversal); err == nil {
		t.Fatal("expected symlink traversal entry to fail manifest check")
	}

	// 2. Two-step relative symlink chain escaping archive root must fail pre-extract.
	chain := strings.Join([]string{
		"lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/a/up -> ..",
		"lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/b/esc -> ../a/up/../..",
	}, "\n")
	if err := inspectTarXzVerboseManifest(chain); err == nil {
		t.Fatal("expected multi-step symlink chain escape to fail manifest check")
	}

	// 3. Normal regular file + safe in-root symlink passes.
	okManifest := strings.Join([]string{
		"drwxr-xr-x 0/0 0 2026-01-01 00:00 pkg/bin",
		"-rwxr-xr-x 0/0 100 2026-01-01 00:00 pkg/bin/tool",
		"lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/bin/tool-alias -> tool",
	}, "\n")
	if err := inspectTarXzVerboseManifest(okManifest); err != nil {
		t.Fatalf("expected safe manifest to pass, got %v", err)
	}

	// 4. Self-symlink and mutual cycles must fail pre-extract.
	selfCycle := "lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/self -> self"
	if err := inspectTarXzVerboseManifest(selfCycle); err == nil {
		t.Fatal("expected self-symlink cycle rejected pre-extract")
	}
	mutualCycle := strings.Join([]string{
		"lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/a -> b",
		"lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/b -> a",
	}, "\n")
	if err := inspectTarXzVerboseManifest(mutualCycle); err == nil {
		t.Fatal("expected mutual symlink cycle rejected pre-extract")
	}

	// 5. Zero-length write at exact buffer cap must not mark truncated.
	cb := &cancelOnOverflowBuffer{maxBytes: 4}
	_, _ = cb.Write([]byte("abcd"))
	_, _ = cb.Write(nil)
	if cb.truncated {
		t.Fatal("expected zero-length write at exact cap not to mark truncated")
	}
}
