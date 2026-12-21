package telemetry

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenNoFollowRejectsNonRegularAndSymlink(t *testing.T) {
	dir := t.TempDir()
	regPath := filepath.Join(dir, "audit.jsonl")

	f, err := openAppendNoFollow(regPath)
	if err != nil {
		t.Fatalf("openAppendNoFollow regular create: %v", err)
	}
	if _, err := f.WriteString("hello\n"); err != nil {
		_ = f.Close()
		t.Fatalf("write regular: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	rf, err := openRegularNoFollow(regPath)
	if err != nil {
		t.Fatalf("openRegularNoFollow regular: %v", err)
	}
	_ = rf.Close()

	// Directories must be rejected by both helpers.
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if af, err := openAppendNoFollow(subDir); err == nil {
		_ = af.Close()
		t.Fatal("openAppendNoFollow must reject directory")
	}
	if df, err := openRegularNoFollow(subDir); err == nil {
		_ = df.Close()
		t.Fatal("openRegularNoFollow must reject directory")
	}

	// Symlinks must be rejected when the OS allows creating them in temp dir.
	linkPath := filepath.Join(dir, "audit-link.jsonl")
	if err := os.Symlink(regPath, linkPath); err != nil {
		t.Skipf("symlink unavailable in test environment: %v", err)
	}
	if af, err := openAppendNoFollow(linkPath); err == nil {
		_ = af.Close()
		t.Fatal("openAppendNoFollow must reject symlink")
	}
	if df, err := openRegularNoFollow(linkPath); err == nil {
		_ = df.Close()
		t.Fatal("openRegularNoFollow must reject symlink")
	}
}
