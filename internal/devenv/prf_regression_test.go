package devenv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateDownloadURLRejectsUserinfoAndIsWithinDirChecksSymlinks(t *testing.T) {
	tmp := t.TempDir()
	m, err := NewManager(Config{
		DataDir:             tmp,
		AllowedDownloadHost: []string{"github.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.validateDownloadURL("https://user:pass@github.com/org/repo/releases/download/v1/a.tar.gz"); err == nil {
		t.Fatal("expected userinfo-bearing download URL rejected")
	}

	base := filepath.Join(tmp, "cache")
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "gomod-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if isWithinDir(base, link) {
		t.Fatal("expected symlink escaping base dir to return false from isWithinDir")
	}
}
