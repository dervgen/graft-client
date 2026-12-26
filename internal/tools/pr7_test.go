package tools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
)

func TestPR7ClassifyGitHubErrorSentinels(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want toolspec.ErrorCode
	}{
		{"forbidden", fmt.Errorf("%w: repo denied", ErrGitHubForbidden), toolspec.ErrCodeModeDenied},
		{"baseline_immutable", fmt.Errorf("%w: immutable", ErrGitHubBaselineImmutable), toolspec.ErrCodeBaselineImmutable},
		{"master_key_required", fmt.Errorf("%w: missing key", ErrGitHubMasterKeyRequired), toolspec.ErrCodeGitHubUnavailable},
	}
	for _, tc := range cases {
		if got := classifyGitHubError(tc.err); got != tc.want {
			t.Errorf("%s: classifyGitHubError() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestPR7PrecheckGitIgnoredChildrenBoundsStdout(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init")
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("*.ign\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alpha_ignored.ign", "beta_ignored.ign", "gamma_ignored.ign", "keep.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	// Small cap holds the first complete NUL-delimited path plus a partial second path.
	ignored := make(map[string]bool)
	precheckGitIgnoredChildrenWithLimit(context.Background(), dir, root, ".", ignored, len("alpha_ignored.ign\x00beta_"))
	if !ignored["alpha_ignored.ign"] {
		t.Fatalf("expected complete first ignored entry to be recorded, got %v", ignored)
	}
	if len(ignored) != 1 {
		t.Fatalf("expected truncated trailing entry to be dropped, got %v", ignored)
	}

	// Tiny cap shorter than the first entry drops everything instead of inserting a partial filename.
	tooSmall := make(map[string]bool)
	precheckGitIgnoredChildrenWithLimit(context.Background(), dir, root, ".", tooSmall, 5)
	if len(tooSmall) != 0 {
		t.Fatalf("expected no partial entries under tiny cap, got %v", tooSmall)
	}
}
