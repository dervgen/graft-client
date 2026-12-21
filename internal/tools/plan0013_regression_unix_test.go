//go:build unix

package tools

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestPlan0013_RepoContractAndPreflightRejectFIFO(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("FIFO test runs on linux")
	}
	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".agents"), 0o755); err != nil {
		t.Fatalf("mkdir .agents: %v", err)
	}
	contractFIFO := filepath.Join(wsDir, RepoContractRelPath)
	if err := syscall.Mkfifo(contractFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo contract: %v", err)
	}
	if _, ok := LoadRepoContract(wsDir); ok {
		t.Fatal("expected LoadRepoContract to reject FIFO without hanging")
	}

	mdFIFO := filepath.Join(wsDir, "notes.md")
	if err := syscall.Mkfifo(mdFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo md: %v", err)
	}
	if cites := ScanBlindCitations(wsDir, []string{"notes.md"}, nil); len(cites) != 0 {
		t.Fatalf("expected ScanBlindCitations to skip FIFO, got %v", cites)
	}
	if _, _, ok := ComputeWorktreeFingerprint(context.Background(), wsDir); ok {
		// Note: ok=true/false depends on git; key contract is that FIFO does not hang.
		t.Log("ComputeWorktreeFingerprint completed without hanging on FIFO")
	}
}
