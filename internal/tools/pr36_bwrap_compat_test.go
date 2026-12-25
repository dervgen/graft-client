package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildBwrapArgsOmitTmpfsSizeForLegacyBubblewrap(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "sub", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	args, err := BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:        wsDir,
		OmitTmpfsSize: true,
		Argv:          []string{"go", "version"},
	})
	if err != nil {
		t.Fatalf("BuildBwrapArgsWithOptions: %v", err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "--size") {
		t.Fatalf("expected no --size flags when OmitTmpfsSize=true, got: %s", joined)
	}
	for _, want := range []string{"--tmpfs /tmp", "--tmpfs /work/.git", "--tmpfs /work/sub/.git"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in bwrap args, got: %s", want, joined)
		}
	}
}
