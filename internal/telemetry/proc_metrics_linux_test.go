//go:build linux

package telemetry

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadCgroupV2MemoryCurrent(t *testing.T) {
	t.Run("systemd unit path", func(t *testing.T) {
		cgRoot := t.TempDir()
		unitDir := filepath.Join(cgRoot, "system.slice", "graft.service")
		if err := os.MkdirAll(unitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(unitDir, "memory.current"), []byte("123456789\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		procCG := filepath.Join(t.TempDir(), "cgroup")
		if err := os.WriteFile(procCG, []byte("0::/system.slice/graft.service\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, ok := readCgroupV2MemoryCurrent(procCG, cgRoot)
		if !ok || got != 123456789 {
			t.Fatalf("got=(%d, %v), want (123456789, true)", got, ok)
		}
	})

	t.Run("root cgroup fallback", func(t *testing.T) {
		cgRoot := t.TempDir()
		if err := os.WriteFile(filepath.Join(cgRoot, "memory.current"), []byte("42000\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		procCG := filepath.Join(t.TempDir(), "cgroup")
		if err := os.WriteFile(procCG, []byte("0::/\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, ok := readCgroupV2MemoryCurrent(procCG, cgRoot)
		if !ok || got != 42000 {
			t.Fatalf("got=(%d, %v), want (42000, true)", got, ok)
		}
	})

	t.Run("rejects path traversal", func(t *testing.T) {
		base := t.TempDir()
		cgRoot := filepath.Join(base, "cgroup")
		if err := os.MkdirAll(cgRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, "memory.current"), []byte("999\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		procCG := filepath.Join(t.TempDir(), "cgroup")
		if err := os.WriteFile(procCG, []byte("0::/../\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := readCgroupV2MemoryCurrent(procCG, cgRoot); ok {
			t.Fatal("expected traversal path in /proc/self/cgroup to be rejected")
		}
	})

	t.Run("missing unified v2 entry returns false", func(t *testing.T) {
		procCG := filepath.Join(t.TempDir(), "cgroup")
		if err := os.WriteFile(procCG, []byte("12:memory:/docker/abc\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := readCgroupV2MemoryCurrent(procCG, t.TempDir()); ok {
			t.Fatal("expected cgroup v1-only file to return false")
		}
	})
}
