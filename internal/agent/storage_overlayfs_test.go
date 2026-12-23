package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBwrapOverlayBackendLifecycleAndLowerdirImmutability(t *testing.T) {
	tmp := t.TempDir()
	lower := filepath.Join(tmp, "head_snapshot")
	if err := os.MkdirAll(lower, 0o700); err != nil {
		t.Fatalf("mkdir lower: %v", err)
	}
	markerPath := filepath.Join(lower, "README.md")
	if err := os.WriteFile(markerPath, []byte("immutable snapshot\n"), 0o400); err != nil {
		t.Fatalf("write lower marker: %v", err)
	}

	backend := bwrapOverlayBackend{}
	overlayBase := filepath.Join(tmp, "workdirs", "wd_1", "overlay", "app")
	mat, err := backend.Create(context.Background(), WorktreeCreateSpec{
		WorkdirID:        "wd_1",
		WorktreeID:       "wt_1",
		Alias:            "app",
		HeadSnapshotRoot: lower,
		OverlayBaseDir:   overlayBase,
		DstRoot:          filepath.Join(tmp, "workdirs", "wd_1", "repos", "app"),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if mat.Backend != StorageBackendBwrapOverlay {
		t.Fatalf("expected backend %q, got %q", StorageBackendBwrapOverlay, mat.Backend)
	}
	if mat.Root != lower || mat.UpperDir == "" || mat.WorkDir == "" {
		t.Fatalf("unexpected materialized overlay spec: %+v", mat)
	}

	wt := ManagedWorktree{
		Alias:    "app",
		Backend:  mat.Backend,
		Root:     mat.Root,
		UpperDir: mat.UpperDir,
		WorkDir:  mat.WorkDir,
	}
	st, err := backend.Status(context.Background(), wt)
	if err != nil {
		t.Fatalf("Status clean: %v", err)
	}
	if st.Dirty || st.DirtyFiles != 0 {
		t.Fatalf("expected clean overlay upperdir, got %+v", st)
	}

	if err := os.WriteFile(filepath.Join(mat.UpperDir, "edited.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write upper file: %v", err)
	}
	st, err = backend.Status(context.Background(), wt)
	if err != nil {
		t.Fatalf("Status dirty: %v", err)
	}
	if !st.Dirty || st.DirtyFiles != 1 || st.DiskBytes == 0 {
		t.Fatalf("expected 1 dirty file in upperdir, got %+v", st)
	}

	if err := backend.Remove(context.Background(), wt, true); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Stat(mat.UpperDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected upperdir removed, stat err=%v", err)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("expected immutable lowerdir snapshot untouched, got err=%v", err)
	}
}

func TestWorkdirManagerRejectsUnavailableBwrapOverlay(t *testing.T) {
	tmp := t.TempDir()
	layout, err := EnsureSandboxLayout(tmp)
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	snaps, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	mgr, err := NewWorkdirManager(layout, snaps, StorageCapabilities{
		BwrapOverlaySupported: false,
		BwrapOverlayError:     "native kernel overlayfs probe failed (fuse-overlayfs disabled)",
		DefaultBackend:        StorageBackendGitWorktree,
	})
	if err != nil {
		t.Fatalf("NewWorkdirManager: %v", err)
	}
	if _, err := mgr.resolveBackend(StorageBackendBwrapOverlay); !errors.Is(err, ErrStorageBackendUnavailable) {
		t.Fatalf("expected ErrStorageBackendUnavailable when bwrap_overlay is unsupported, got %v", err)
	}
}
