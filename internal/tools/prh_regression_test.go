package tools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestNormalizeVerifyCommandPythonFlagsAndTripleQuotes(t *testing.T) {
	trivialCases := [][]string{
		{"python3", "-W", "ignore", "-c", "pass"},
		{"python3", "-X", "dev", "-c", "print('ok')"},
		{"python3", "--check-hash-based-pycs", "always", "-c", "pass"},
		{"python3", "-O", "-c", "assert False"},
		{"python3", "-OO", "-c", "assert 1 == 1"},
		{"python3", "-c", `print("""a " assert 1 " b""")`},
		{"python3", "-c", `print('''a ' assert 1 ' b''')`},
	}
	for _, argv := range trivialCases {
		if _, isTrivial := NormalizeVerifyCommand(argv); !isTrivial {
			t.Fatalf("expected %v to be rejected as trivial", argv)
		}
	}
	nonTrivial := []string{"python3", "-c", "import os; assert os.path.exists('x')"}
	if _, isTrivial := NormalizeVerifyCommand(nonTrivial); isTrivial {
		t.Fatalf("expected %v to be accepted as real verify command", nonTrivial)
	}
	existing := []string{"python3", "-c", "assert 1 == 1"}
	if _, isTrivial := NormalizeVerifyCommand(existing); isTrivial {
		t.Fatalf("expected %v to remain non-trivial", existing)
	}
}

func TestListFilesEmptyIgnoredDirAndLiteralStartDir(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("empty_ignored/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "empty_ignored"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "pkg[1]"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "pkg[1]", "keep.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "pkg[1]", "skip.log"), []byte("no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("empty_ignored/\n*.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	dirs, _, err := listEntriesViaWalk(context.Background(), repo, root, ".", "", 2, "dirs", false, true, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(dirs, "empty_ignored/") {
		t.Fatalf("expected empty ignored dir filtered out, got %v", dirs)
	}
	files, _, err := listEntriesViaWalk(context.Background(), repo, root, "pkg[1]", "", 2, "files", false, true, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(files, "pkg[1]/keep.txt") || slices.Contains(files, "pkg[1]/skip.log") {
		t.Fatalf("expected literal startDir pkg[1] to keep keep.txt and filter skip.log, got %v", files)
	}
}
