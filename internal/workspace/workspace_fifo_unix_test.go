//go:build unix

package workspace

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOpenReadRejectsFIFOWithoutBlocking(t *testing.T) {
	wsDir := t.TempDir()
	fifoPath := filepath.Join(wsDir, "blocked.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	if _, err := OpenRead(wsDir, "blocked.fifo"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("OpenRead on FIFO = %v, want ErrPathEscape", err)
	}
}
