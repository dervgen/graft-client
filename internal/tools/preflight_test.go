package tools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func initPreflightGitRepo(t *testing.T, dir string) {
	t.Helper()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	if err := os.MkdirAll(filepath.Join(dir, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "a.md"), []byte("# A\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "b.md"), []byte("# B\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "init")
}

func TestNormalizeVerifyCommand(t *testing.T) {
	for _, argv := range [][]string{
		nil,
		{"echo", "ok"},
		{"/bin/ls", "-la"},
		{"cat", "README.md"},
		{"git", "status"},
		{"pwd"},
		{"python3", "--version"},
		{"go", "version"},
		{"node", "-v"},
		{"go", "test", "--help"},
		{"python3", "-c", "print('ok')"},
	} {
		if norm, trivial := NormalizeVerifyCommand(argv); !trivial || norm != "" {
			t.Fatalf("expected %v to be trivial, got norm=%q trivial=%v", argv, norm, trivial)
		}
	}
	norm, trivial := NormalizeVerifyCommand([]string{"/usr/bin/python", "./scripts/check.py", "--strict"})
	if trivial || norm != "python3 scripts/check.py --strict" {
		t.Fatalf("unexpected normalization: norm=%q trivial=%v", norm, trivial)
	}
	norm, trivial = NormalizeVerifyCommand([]string{"python3", "-c", "assert 1 == 1"})
	if trivial || norm == "" {
		t.Fatalf("expected python assert check to remain non-trivial, got norm=%q trivial=%v", norm, trivial)
	}
	norm, trivial = NormalizeVerifyCommand([]string{"go", "test", "./..."})
	if trivial || norm != "go test ./..." {
		t.Fatalf("unexpected normalization: norm=%q trivial=%v", norm, trivial)
	}
}

func TestWorktreeFingerprintReadOnlyAndSensitiveToEdits(t *testing.T) {
	dir := t.TempDir()
	initPreflightGitRepo(t, dir)
	ctx := context.Background()

	h1, ok1, dirty1 := ComputeWorktreeFingerprint(ctx, dir)
	if !ok1 || dirty1 || h1 == "" {
		t.Fatalf("expected clean git fingerprint, got h=%q ok=%v dirty=%v", h1, ok1, dirty1)
	}

	// Tracked edit changes hash and flips hasDirty.
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h2, ok2, dirty2 := ComputeWorktreeFingerprint(ctx, dir)
	if !ok2 || !dirty2 || h2 == h1 {
		t.Fatalf("expected changed dirty fingerprint, got h1=%q h2=%q dirty=%v", h1, h2, dirty2)
	}

	// Untracked content edit changes hash even at same path.
	untracked := filepath.Join(dir, "docs", "note.md")
	if err := os.WriteFile(untracked, []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h3, _, _ := ComputeWorktreeFingerprint(ctx, dir)
	if err := os.WriteFile(untracked, []byte("v22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h4, _, _ := ComputeWorktreeFingerprint(ctx, dir)
	if h3 == h2 || h4 == h3 {
		t.Fatalf("expected untracked edits to change fingerprint: h2=%q h3=%q h4=%q", h2, h3, h4)
	}
}

func TestScanBlindCitations(t *testing.T) {
	dir := t.TempDir()
	initPreflightGitRepo(t, dir)
	md := "---\nreferences:\n  - docs/a.md\n  - docs/missing.md\n  - \"README.md\"\n---\n" +
		"See [B](./b.md#sec), [ext](https://example.com/x), [anchor](#top), and [escape](../outside.md).\n" +
		"```\n[code](./a.md)\n```\n"
	if err := os.WriteFile(filepath.Join(dir, "docs", "rfc.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	changed := ChangedMarkdownPaths(context.Background(), dir)
	if !slices.Equal(changed, []string{"docs/rfc.md"}) {
		t.Fatalf("unexpected changed markdown paths: %v", changed)
	}
	unverified := ScanBlindCitations(dir, changed, map[string]bool{"docs/b.md": true})
	want := []string{"README.md", "docs/a.md"}
	if !slices.Equal(unverified, want) {
		t.Fatalf("expected unverified=%v, got %v", want, unverified)
	}

	// Symlinked cited file must be ignored rather than followed via Stat.
	symTarget := filepath.Join(dir, "docs", "sym_a.md")
	if err := os.Symlink(filepath.Join(dir, "docs", "a.md"), symTarget); err == nil {
		mdSym := "See [Sym](./sym_a.md).\n"
		if err := os.WriteFile(filepath.Join(dir, "docs", "sym_ref.md"), []byte(mdSym), 0o644); err == nil {
			got := ScanBlindCitations(dir, []string{"docs/sym_ref.md"}, nil)
			if len(got) != 0 {
				t.Fatalf("expected symlink citation to be skipped, got %v", got)
			}
		}
	}
}

func TestSearchHitDoesNotSatisfyContractGuidance(t *testing.T) {
	dir := t.TempDir()
	initPreflightGitRepo(t, dir)
	_ = os.MkdirAll(filepath.Join(dir, ".agents"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "rfcs"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "rfcs", "GOVERNANCE.md"), []byte("# Gov\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "rfcs", "0159.md"), []byte("# RFC\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".agents", "graft.json"), []byte(`{"schema_version":1,"guidance":[{"glob":"rfcs/**","read":["rfcs/GOVERNANCE.md"]}]}`), 0o644)

	rep := EvaluatePreflight(context.Background(), dir, PreflightInput{
		SearchHitPaths: map[string]bool{"rfcs/GOVERNANCE.md": true},
	})
	if !slices.Contains(rep.UnreadDirGuidance, "rfcs/GOVERNANCE.md") {
		t.Fatalf("search_text hit must not satisfy contract guidance read, got %+v", rep)
	}
	repRead := EvaluatePreflight(context.Background(), dir, PreflightInput{
		ReadGuidance: map[string]bool{"rfcs/GOVERNANCE.md": true},
	})
	if slices.Contains(repRead.UnreadDirGuidance, "rfcs/GOVERNANCE.md") {
		t.Fatalf("ReadGuidance must satisfy contract guidance read, got %+v", repRead)
	}
}

func TestScanDiffBlindCitationsIgnoresUntouchedHistoricalLinks(t *testing.T) {
	dir := t.TempDir()
	initPreflightGitRepo(t, dir)
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	_ = os.WriteFile(filepath.Join(dir, "docs", "c.md"), []byte("# C\n"), 0o644)
	indexPath := filepath.Join(dir, "docs", "index.md")
	orig := "---\nreferences:\n  - docs/a.md\n---\n\nSee [A](./a.md).\n```\nstart fence\n"
	if err := os.WriteFile(indexPath, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "add index with historical links")

	// 1. Add a line inside an existing fenced code block + a clean read link outside:
	//    untouched docs/a.md (frontmatter + body) and fenced ./b.md must NOT be flagged.
	updated := orig + "[B-in-code](./b.md)\n```\nSee [C](./c.md).\n"
	if err := os.WriteFile(indexPath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	got, total := ScanDiffBlindCitations(context.Background(), dir, []string{"docs/index.md"}, map[string]bool{"docs/c.md": true})
	if total != 0 || len(got) != 0 {
		t.Fatalf("expected untouched/fenced/read citations to be ignored, got total=%d paths=%v", total, got)
	}

	// 2. Adding a new unread frontmatter reference and body link MUST flag only those additions.
	updated2 := "---\nreferences:\n  - docs/a.md\n  - docs/b.md\n---\n\nSee [A](./a.md).\n```\nstart fence\n```\nSee [C](./c.md).\n"
	if err := os.WriteFile(indexPath, []byte(updated2), 0o644); err != nil {
		t.Fatal(err)
	}
	got2, total2 := ScanDiffBlindCitations(context.Background(), dir, []string{"docs/index.md"}, nil)
	if total2 != 2 || !slices.Equal(got2, []string{"docs/b.md", "docs/c.md"}) {
		t.Fatalf("expected only newly added [docs/b.md docs/c.md], got total=%d paths=%v", total2, got2)
	}

	// 3. > maxUnverifiedCitations reports total and truncation flag accurately in EvaluatePreflight.
	var sb strings.Builder
	for i := 0; i < 30; i++ {
		name := "docs/ref_" + string(rune('a'+(i/26))) + string(rune('a'+(i%26))) + ".md"
		_ = os.WriteFile(filepath.Join(dir, name), []byte("# R\n"), 0o644)
		sb.WriteString("See [" + name + "](../" + name + ").\n")
	}
	run("add", "docs")
	run("reset", "HEAD", "--", "docs/index.md")
	run("commit", "-m", "add ref target docs")
	_ = os.WriteFile(filepath.Join(dir, "docs", "many.md"), []byte(sb.String()), 0o644)
	rep := EvaluatePreflight(context.Background(), dir, PreflightInput{})
	if rep.CitationScope != "mixed" || !rep.UnverifiedCitationsTruncated || rep.UnverifiedCitationsTotal != 32 || len(rep.UnverifiedCitations) != maxUnverifiedCitations {
		t.Fatalf("unexpected truncation metadata: scope=%q truncated=%v total=%d len=%d", rep.CitationScope, rep.UnverifiedCitationsTruncated, rep.UnverifiedCitationsTotal, len(rep.UnverifiedCitations))
	}

	// 4. Single untracked file reports full_file; tracked-only modification reports diff_added.
	_, _, scopeFull := scanDiffBlindCitationsWithScope(context.Background(), dir, []string{"docs/many.md"}, nil)
	if scopeFull != "full_file" {
		t.Fatalf("expected full_file scope for untracked markdown, got %q", scopeFull)
	}
	_, _, scopeDiff := scanDiffBlindCitationsWithScope(context.Background(), dir, []string{"docs/index.md"}, nil)
	if scopeDiff != "diff_added" {
		t.Fatalf("expected diff_added scope for tracked markdown, got %q", scopeDiff)
	}

	// 5. CommonMark fence matching: 3 backticks inside a 4-backtick fence must not close it,
	//    and a 4-space indented fence line must not open a fence.
	nestedMD := strings.Join([]string{
		"````markdown",
		"```",
		"[inner](./a.md)",
		"```",
		"[still-fenced](./b.md)",
		"````",
		"    ```",
		"[outside](./c.md)",
	}, "\n") + "\n"
	cites := extractLocalCitationsForLines("docs/fence.md", nestedMD, nil)
	if !slices.Equal(cites, []string{"docs/c.md"}) {
		t.Fatalf("expected only [docs/c.md] outside 4-backtick fence, got %v", cites)
	}
}

func TestIsNonVerifyInvocationBlocksPythonInlineProbes(t *testing.T) {
	for _, argv := range [][]string{
		{"python3", "-c", "# assert"},
		{"python3", "-u", "-c", "print('pytest')"},
		{"python3", "-Bc", "pass"},
		{"python", "-c", "import unittest"},
	} {
		if _, trivial := NormalizeVerifyCommand(argv); !trivial {
			t.Fatalf("expected inline python probe %v to be marked non-verify (trivial)", argv)
		}
	}
	if _, trivial := NormalizeVerifyCommand([]string{"python3", "-m", "pytest", "-q"}); trivial {
		t.Fatal("expected python3 -m pytest -q to remain a valid verify command")
	}
}
