package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestWorkspaceContextRulesSkillsAndToolchain(t *testing.T) {
	wsDir := t.TempDir()
	outsideDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("AGENTS.md", "# Root Agent Guidelines\nAlways run tests.\n")
	mustWrite("GEMINI.md", "Prefer small diffs.\n")
	mustWrite(".agents/rules/01-style.md", "Follow Go style.\n")
	mustWrite(".agents/rules/02-big.md", strings.Repeat("rule line padding\n", 1800)) // > 24 KiB -> truncated to 24 KiB
	mustWrite(".agents/rules/03-extra.md", strings.Repeat("extra rule line\n", 1200)) // consumes remaining 32 KiB budget
	mustWrite(".agents/rules/04-over.md", strings.Repeat("overflow rule\n", 200))     // exceeds 32 KiB total -> pointer_only
	mustWrite(".agents/rules/.env", "SECRET=nope\n")
	mustWrite(".agents/rules/client_secret.md", "SECRET=nope\n")
	mustWrite("internal/sub/AGENTS.md", "Subdirectory rules apply here.\n")
	mustWrite(".agents/skills/review-helper/SKILL.md", "---\nname: review-helper\ndescription: >-\n  Guide structured code review\n  and verification checks.\n---\n\n# Detailed Skill Body\nDo not inline this body.\n")
	mustWrite("justfile", "set shell := [\"bash\"]\n\ncheck:\n\tgo test ./...\n\nlint:\n\tgo vet ./...\n")
	mustWrite("package.json", `{"packageManager":"pnpm@10.0.0","scripts":{"test":"vitest run","lint":"eslint ."}}`)
	mustWrite("pyproject.toml", "[project]\nname='demo'\n[tool.pytest.ini_options]\n[tool.ruff]\n")

	outsideRule := filepath.Join(outsideDir, "outside.md")
	if err := os.WriteFile(outsideRule, []byte("OUTSIDE_LEAK"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(outsideRule, filepath.Join(wsDir, ".agents", "rules", "escape.md"))

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_ctx", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	res := execSvc.Execute(context.Background(), "workspace_context", map[string]any{
		"workspace_id": "wt_ctx",
		"path":         "internal/sub",
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("workspace_context failed: %s", res.Text)
	}
	for _, leak := range []string{"OUTSIDE_LEAK", "SECRET=nope", "Do not inline this body", ".env", "client_secret"} {
		if strings.Contains(res.Text, leak) {
			t.Fatalf("workspace_context leaked %q:\n%s", leak, res.Text)
		}
	}

	var parsed struct {
		Untrusted  bool               `json:"untrusted_repo_context"`
		Provenance string             `json:"provenance"`
		Rules      []ruleContextEntry `json:"rules"`
		Skills     []skillIndexEntry  `json:"skills"`
		Toolchain  toolchainProbe     `json:"toolchain"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatal(err)
	}
	if !parsed.Untrusted || parsed.Provenance != "workspace_file" {
		t.Fatalf("expected untrusted_repo_context=true and provenance=workspace_file, got %+v", parsed)
	}
	if len(parsed.Rules) < 5 {
		t.Fatalf("expected ancestor + .agents/rules entries, got %+v", parsed.Rules)
	}
	if parsed.Rules[0].Path != "AGENTS.md" {
		t.Fatalf("expected root AGENTS.md first, got %q", parsed.Rules[0].Path)
	}

	var sawTrunc, sawPointer, sawSubdir bool
	for _, r := range parsed.Rules {
		if r.Path == ".agents/rules/02-big.md" && r.Truncated && len(r.Content) <= maxRuleFileBytes {
			sawTrunc = true
		}
		if r.Path == ".agents/rules/04-over.md" && r.PointerOnly && r.Content == "" {
			sawPointer = true
		}
		if r.Path == "internal/sub/AGENTS.md" && strings.Contains(r.Content, "Subdirectory rules") {
			sawSubdir = true
		}
	}
	if !sawTrunc || !sawPointer || !sawSubdir {
		t.Fatalf("missing expected rule behaviors: trunc=%v pointer=%v subdir=%v rules=%+v", sawTrunc, sawPointer, sawSubdir, parsed.Rules)
	}

	if len(parsed.Skills) != 1 || parsed.Skills[0].Name != "review-helper" || !strings.Contains(parsed.Skills[0].Description, "structured code review") {
		t.Fatalf("unexpected skills index: %+v", parsed.Skills)
	}
	if parsed.Toolchain.GoModule != "example.com/demo" || len(parsed.Toolchain.JustRecipes) < 2 || len(parsed.Toolchain.PythonTools) < 2 {
		t.Fatalf("unexpected toolchain probe: %+v", parsed.Toolchain)
	}
	joinedSuggested := strings.Join(parsed.Toolchain.SuggestedCommands, ",")
	for _, want := range []string{"go test ./...", "just check", "pnpm run test", "pytest"} {
		if !strings.Contains(joinedSuggested, want) {
			t.Fatalf("missing suggested command %q in %q", want, joinedSuggested)
		}
	}

	// Verify workspace_context surfaces ro_deps and sandbox_mounts when read-only companion repos exist.
	_ = reg.Register(workspace.Workspace{
		ID:     "wt_ctx_rodep",
		Repo:   "fulgur",
		Branch: "main",
		Root:   wsDir,
		Mode:   workspace.ModeExec,
		Kind:   workspace.KindSession,
		RoDeps: []workspace.RoDepSpec{{WorkspaceID: "ws_aether", MountName: "aether"}},
	})
	roCtxRes := execSvc.Execute(context.Background(), "workspace_context", map[string]any{
		"workspace_id": "wt_ctx_rodep",
	}, workspace.ModeExec)
	if roCtxRes.IsError || !strings.Contains(roCtxRes.Text, `"/workspace/fulgur"`) || !strings.Contains(roCtxRes.Text, `"/workspace/aether"`) {
		t.Fatalf("expected workspace_context to include sandbox_mounts for ro_deps, got err=%v text=%s", roCtxRes.IsError, roCtxRes.Text)
	}
}

func TestListFilesDepthDirsAndIgnoreFiltering(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(".gitignore", "ignored_out/\n*.log\n")
	mustWrite("ignored_out/artifact.txt", "ignored\n")
	mustWrite("debug.log", "ignored\n")
	mustWrite("node_modules/pkg/index.js", "ignored\n")
	mustWrite("bazel-bin/out.txt", "ignored\n")
	mustWrite("pkg/service.go", "package pkg\n")
	mustWrite("pkg/deep/nested.go", "package deep\n")
	mustWrite(".env", "SECRET=1\n")

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_ls", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// Default files mode excludes .gitignore and build caches.
	res := execSvc.Execute(context.Background(), "list_files", map[string]any{"workspace_id": "wt_ls"}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("list_files failed: %s", res.Text)
	}
	for _, skip := range []string{"ignored_out", "debug.log", "node_modules", "bazel-bin", ".env", ".git/"} {
		if strings.Contains(res.Text, skip) {
			t.Fatalf("list_files leaked ignored/sensitive entry %q: %s", skip, res.Text)
		}
	}
	if strings.Contains(res.Text, `".git"`) {
		t.Fatalf("list_files leaked .git: %s", res.Text)
	}
	if !strings.Contains(res.Text, "pkg/deep/nested.go") {
		t.Fatalf("expected pkg/deep/nested.go in list_files: %s", res.Text)
	}

	// max_depth=1 with entry_type=all shows direct children dirs/files only.
	resDepth := execSvc.Execute(context.Background(), "list_files", map[string]any{
		"workspace_id": "wt_ls",
		"max_depth":    1,
		"entry_type":   "all",
	}, workspace.ModeRead)
	if resDepth.IsError {
		t.Fatalf("list_files max_depth=1 failed: %s", resDepth.Text)
	}
	if !strings.Contains(resDepth.Text, `"pkg/"`) || strings.Contains(resDepth.Text, "pkg/service.go") || strings.Contains(resDepth.Text, "ignored_out") {
		t.Fatalf("unexpected max_depth=1 output: %s", resDepth.Text)
	}

	// include_ignored=true exposes ignored_out/artifact.txt while keeping .git and .env blocked.
	resInc := execSvc.Execute(context.Background(), "list_files", map[string]any{
		"workspace_id":    "wt_ls",
		"include_ignored": true,
	}, workspace.ModeRead)
	if resInc.IsError || !strings.Contains(resInc.Text, "ignored_out/artifact.txt") {
		t.Fatalf("include_ignored=true missing ignored_out/artifact.txt: %s", resInc.Text)
	}
	if strings.Contains(resInc.Text, ".env") || strings.Contains(resInc.Text, ".git/") {
		t.Fatalf("include_ignored=true must still block secrets/.git: %s", resInc.Text)
	}
}

func TestSearchTextScopedContextAndModes(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("pkg/alpha.go", "package pkg\n// before line\nconst Token = \"TargetValue\"\n// after line\n")
	mustWrite("pkg/beta.go", "package pkg\nconst A = \"TargetValue\"\nconst B = \"TargetValue\"\n")
	mustWrite("other/skip.go", "package other\nconst C = \"TargetValue\"\n")
	mustWrite("node_modules/ignored.js", "TargetValue\n")

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_search", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	ctx := context.Background()

	// Scoped subdir + case_insensitive + context_lines.
	res := execSvc.Execute(ctx, "search_text", map[string]any{
		"workspace_id":     "wt_search",
		"path":             "pkg",
		"query":            "targetvalue",
		"case_insensitive": true,
		"context_lines":    1,
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("search_text failed: %s", res.Text)
	}
	if strings.Contains(res.Text, "other/skip.go") || strings.Contains(res.Text, "node_modules") {
		t.Fatalf("search_text escaped path scope or included node_modules: %s", res.Text)
	}
	if !strings.Contains(res.Text, "// before line") || !strings.Contains(res.Text, "// after line") {
		t.Fatalf("search_text missing before/after context lines: %s", res.Text)
	}

	// files_only mode.
	resFiles := execSvc.Execute(ctx, "search_text", map[string]any{
		"workspace_id": "wt_search",
		"query":        "TargetValue",
		"mode":         "files_only",
	}, workspace.ModeRead)
	if resFiles.IsError || !strings.Contains(resFiles.Text, "pkg/alpha.go") || !strings.Contains(resFiles.Text, "pkg/beta.go") {
		t.Fatalf("search_text files_only unexpected output: %s", resFiles.Text)
	}

	// count mode.
	resCount := execSvc.Execute(ctx, "search_text", map[string]any{
		"workspace_id": "wt_search",
		"path":         "pkg",
		"query":        "TargetValue",
		"mode":         "count",
	}, workspace.ModeRead)
	if resCount.IsError || !strings.Contains(resCount.Text, `"matches": 2`) {
		t.Fatalf("search_text count unexpected output: %s", resCount.Text)
	}

	// Go fallback explicitly skips node_modules and honors subdir + modes.
	goCounts, _, err := searchCountsWithGoRoot(ctx, wsDir, ".", "TargetValue", "", nil, nil, false, 50)
	if err != nil || len(goCounts) != 3 {
		t.Fatalf("searchCountsWithGoRoot got %+v, err=%v", goCounts, err)
	}
}

func TestReadFileOutlineAndRanges(t *testing.T) {
	wsDir := t.TempDir()
	goSrc := `package sample

import "fmt"

type Widget struct {
	Name string
}

type Runner interface {
	Run() error
}

func Helper(v int) string {
	return fmt.Sprintf("%d", v)
}

func (w *Widget) Label() string {
	return w.Name
}
`
	if err := os.WriteFile(filepath.Join(wsDir, "widget.go"), []byte(goSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	pySrc := "class Store:\n    pass\n\ndef fetch_items(limit: int):\n    return []\n"
	if err := os.WriteFile(filepath.Join(wsDir, "store.py"), []byte(pySrc), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_out", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// Go AST outline.
	resGo := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_out",
		"path":         "widget.go",
		"mode":         "outline",
	}, workspace.ModeRead)
	if resGo.IsError {
		t.Fatalf("read_file go outline failed: %s", resGo.Text)
	}
	var parsedGo struct {
		Parser  string          `json:"parser"`
		Symbols []outlineSymbol `json:"symbols"`
	}
	if err := json.Unmarshal([]byte(resGo.Text), &parsedGo); err != nil {
		t.Fatal(err)
	}
	if parsedGo.Parser != "go/ast" || len(parsedGo.Symbols) < 6 {
		t.Fatalf("unexpected go/ast outline: %+v", parsedGo)
	}
	if !strings.Contains(resGo.Text, "Widget.Label") || !strings.Contains(resGo.Text, "Helper(v int) string") {
		t.Fatalf("missing expected Go signatures in outline: %s", resGo.Text)
	}

	// Python heuristic outline.
	resPy := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_out",
		"path":         "store.py",
		"mode":         "outline",
	}, workspace.ModeRead)
	if resPy.IsError || !strings.Contains(resPy.Text, `"parser": "heuristic"`) || !strings.Contains(resPy.Text, "fetch_items") {
		t.Fatalf("unexpected python outline: %s", resPy.Text)
	}

	// Multi-range read_file.
	resRng := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_out",
		"path":         "widget.go",
		"ranges": []any{
			map[string]any{"start_line": 5, "end_line": 7},
			map[string]any{"start_line": 17, "end_line": 19},
		},
	}, workspace.ModeRead)
	if resRng.IsError || !strings.Contains(resRng.Text, "type Widget struct") || !strings.Contains(resRng.Text, "func (w *Widget) Label()") {
		t.Fatalf("multi-range read_file failed: %s", resRng.Text)
	}
}

func TestGitInspectShowBlameRangesAndPagination(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", wsDir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=alice", "GIT_AUTHOR_EMAIL=alice@example.com", "GIT_COMMITTER_NAME=alice", "GIT_COMMITTER_EMAIL=alice@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	// Create a feature branch commit touching both main.go and (hypothetically) a sensitive path.
	run("checkout", "-b", "feat/review")
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("HISTORIC_SECRET=never_show\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "main.go"), []byte("package demo\n\nfunc Greet() string {\n\treturn \"hello from feature\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "main.go", ".env")
	run("commit", "-m", "feat: update greet message")

	// Add an untracked non-sensitive file + untracked secret file.
	if err := os.WriteFile(filepath.Join(wsDir, "NEW_FILE.md"), []byte("untracked review target\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "prod.key"), []byte("PRIVATE_KEY"), 0o600); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_git", Repo: "demo", Branch: "feat/review", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	ctx := context.Background()

	// 1. Safe base_ref + head_ref three-dot diff works while direct .. inside base_ref stays blocked.
	resCompare := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_git",
		"action":       "diff",
		"base_ref":     "main",
		"head_ref":     "HEAD",
		"diff_mode":    "three_dot",
	}, workspace.ModeRead)
	if resCompare.IsError || !strings.Contains(resCompare.Text, "hello from feature") || strings.Contains(resCompare.Text, "HISTORIC_SECRET") {
		t.Fatalf("three-dot compare failed or leaked secret: %+v", resCompare)
	}

	resBadRef := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_git",
		"action":       "diff",
		"base_ref":     "main..HEAD",
	}, workspace.ModeRead)
	if !resBadRef.IsError {
		t.Fatal("expected base_ref with '..' to remain rejected")
	}

	// 2. action=show displays commit message & scrubbed patch without leaking .env or quoted-space secrets.
	resShow := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_git",
		"action":       "show",
		"base_ref":     "HEAD",
	}, workspace.ModeRead)
	if resShow.IsError || !strings.Contains(resShow.Text, "feat: update greet message") || strings.Contains(resShow.Text, "HISTORIC_SECRET") {
		t.Fatalf("git_inspect show unexpected result: %+v", resShow)
	}

	// Verify quoted diff --git headers with spaces + sensitive filenames are scrubbed by filterSensitiveDiffHunks.
	quotedShow := "commit deadbeef\n\ndiff --git \"a/certs/my server.key\" \"b/certs/my server.key\"\nnew file mode 100644\n--- /dev/null\n+++ \"b/certs/my server.key\"\n@@ -0,0 +1 @@\n+SECRET_KEY_VALUE\ndiff --git a/ok.txt b/ok.txt\n--- a/ok.txt\n+++ b/ok.txt\n@@ -1 +1 @@\n-old\n+new\n"
	scrubbed := filterSensitiveDiffHunks(quotedShow)
	if strings.Contains(scrubbed, "SECRET_KEY_VALUE") || !strings.Contains(scrubbed, "+new") {
		t.Fatalf("filterSensitiveDiffHunks failed on quoted sensitive path:\n%s", scrubbed)
	}

	// 3. action=blame returns parsed lines and blocks .env.
	resBlame := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_git",
		"action":       "blame",
		"path":         "main.go",
		"start_line":   1,
		"end_line":     5,
	}, workspace.ModeRead)
	if resBlame.IsError || !strings.Contains(resBlame.Text, "alice") || !strings.Contains(resBlame.Text, "hello from feature") {
		t.Fatalf("git_inspect blame failed: %+v", resBlame)
	}
	resBlameEnv := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_git",
		"action":       "blame",
		"path":         ".env",
	}, workspace.ModeRead)
	if !resBlameEnv.IsError {
		t.Fatal("git_inspect blame(.env) must fail closed")
	}

	// 4. diff_stat reports untracked NEW_FILE.md without prod.key.
	resStat := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_git",
		"action":       "diff_stat",
		"base_ref":     "main",
	}, workspace.ModeRead)
	if resStat.IsError || !strings.Contains(resStat.Text, "NEW_FILE.md") || strings.Contains(resStat.Text, "prod.key") {
		t.Fatalf("git_inspect diff_stat untracked mismatch: %s", resStat.Text)
	}

	// 5. diff pagination via offset & max_bytes across UTF-8 content.
	var big strings.Builder
	big.WriteString("package demo\n")
	for i := 0; i < 40; i++ {
		big.WriteString("// 注释行 line for pagination testing across UTF-8 runes\n")
	}
	if err := os.WriteFile(filepath.Join(wsDir, "main.go"), []byte(big.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	p1 := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_git",
		"action":       "diff",
		"max_bytes":    512,
		"offset":       0,
	}, workspace.ModeRead)
	if p1.IsError {
		t.Fatalf("paged diff page 1 failed: %s", p1.Text)
	}
	var page1 struct {
		Truncated  bool   `json:"truncated"`
		NextOffset int    `json:"next_offset"`
		TotalBytes int    `json:"total_bytes"`
		Output     string `json:"output"`
	}
	if err := json.Unmarshal([]byte(p1.Text), &page1); err != nil {
		t.Fatal(err)
	}
	if !page1.Truncated || page1.NextOffset <= 0 || page1.NextOffset >= page1.TotalBytes {
		t.Fatalf("unexpected page1 metadata: %+v", page1)
	}
	p2 := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_git",
		"action":       "diff",
		"max_bytes":    512,
		"offset":       page1.NextOffset,
	}, workspace.ModeRead)
	if p2.IsError || !strings.Contains(p2.Text, "pagination testing") {
		t.Fatalf("paged diff page 2 failed: %s", p2.Text)
	}
}

func TestRunCommandAsyncStatusKillAndEviction(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)
	slowTest := `package demo

import (
	"fmt"
	"testing"
	"time"
)

func TestAsyncSlow(t *testing.T) {
	fmt.Println("ASYNC_STEP_START")
	time.Sleep(3 * time.Second)
	fmt.Println("ASYNC_STEP_DONE")
}
`
	if err := os.WriteFile(filepath.Join(wsDir, "async_test.go"), []byte(slowTest), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_async", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeExec, Kind: workspace.KindSession})
	_ = reg.Register(workspace.Workspace{ID: "wt_other", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeExec, Kind: workspace.KindSession})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:         reg,
		MaxMode:          workspace.ModeExec,
		Capabilities:     toolspec.CapabilityPolicy{},
		UnsafeNoSandbox:  true,
		IsLoopbackListen: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	ctx := context.Background()

	// 1. Start slow test with wait_seconds=0 -> returns running + task_id immediately.
	startRes := execSvc.Execute(ctx, "run_tests", map[string]any{
		"workspace_id":    "wt_async",
		"runner":          "go",
		"verbose":         true,
		"filter":          "TestAsyncSlow",
		"wait_seconds":    0,
		"timeout_seconds": 30,
	}, workspace.ModeExec)
	if startRes.IsError {
		t.Fatalf("async run_tests failed to launch: %s", startRes.Text)
	}
	var started struct {
		TaskID string `json:"task_id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(startRes.Text), &started); err != nil {
		t.Fatal(err)
	}
	if started.Status != "running" || !strings.HasPrefix(started.TaskID, "task_") {
		t.Fatalf("expected running task_id, got %+v", started)
	}
	if strings.Contains(startRes.Text, `"exit_code"`) {
		t.Fatalf("running task payload must omit exit_code until completion: %s", startRes.Text)
	}

	// 2. While running, edit_file and second run_command on wt_async are rejected, and wt_other cannot read task_id.
	editBusy := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_async",
		"path":         "main.go",
		"edits":        []any{map[string]any{"old_text": "hello", "new_text": "world"}},
	}, workspace.ModeExec)
	if !editBusy.IsError || !strings.Contains(editBusy.Text, started.TaskID) {
		t.Fatalf("expected edit_file to fail while background task runs, got %+v", editBusy)
	}

	crossTenant := execSvc.Execute(ctx, "task_status", map[string]any{
		"workspace_id": "wt_other",
		"task_id":      started.TaskID,
	}, workspace.ModeExec)
	if !crossTenant.IsError || !strings.Contains(crossTenant.Text, "not found") {
		t.Fatalf("expected cross-workspace task lookup to fail, got %+v", crossTenant)
	}

	// 3. Kill running task, verify status and that edit_file now succeeds.
	killRes := execSvc.Execute(ctx, "task_cancel", map[string]any{
		"workspace_id": "wt_async",
		"task_id":      started.TaskID,
	}, workspace.ModeExec)
	if killRes.IsError || !strings.Contains(killRes.Text, `"status": "killed"`) {
		t.Fatalf("kill failed: %+v", killRes)
	}

	editFree := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_async",
		"path":         "main.go",
		"edits":        []any{map[string]any{"old_text": `return "hello"`, "new_text": `return "ok"`}},
	}, workspace.ModeExec)
	if editFree.IsError {
		t.Fatalf("edit_file after kill failed: %s", editFree.Text)
	}
	editRestore := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_async",
		"path":         "main.go",
		"edits":        []any{map[string]any{"old_text": `return "ok"`, "new_text": `return "hello"`}},
	}, workspace.ModeExec)
	if editRestore.IsError {
		t.Fatalf("restore edit_file failed: %s", editRestore.Text)
	}

	// 4. Launch fast async command with wait_seconds=0, poll status until completed, and test offset_bytes paging.
	fastRes := execSvc.Execute(ctx, "run_tests", map[string]any{
		"workspace_id":    "wt_async",
		"runner":          "go",
		"verbose":         true,
		"filter":          "TestGreet",
		"wait_seconds":    0,
		"timeout_seconds": 30,
	}, workspace.ModeExec)
	if fastRes.IsError {
		t.Fatalf("fast async run_tests failed: %s", fastRes.Text)
	}
	var fastStarted struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal([]byte(fastRes.Text), &fastStarted)

	var finalStatus struct {
		Status string `json:"status"`
		Output string `json:"output"`
	}
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		stRes := execSvc.Execute(ctx, "task_status", map[string]any{
			"workspace_id": "wt_async",
			"task_id":      fastStarted.TaskID,
			"offset_bytes": 0,
			"max_bytes":    512,
		}, workspace.ModeExec)
		_ = json.Unmarshal([]byte(stRes.Text), &finalStatus)
		if finalStatus.Status != taskStatusRunning {
			if stRes.IsError {
				t.Fatalf("expected completed status IsError=false, got %s", stRes.Text)
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if finalStatus.Status != taskStatusCompleted || !strings.Contains(finalStatus.Output, "TestGreet") {
		t.Fatalf("expected completed fast task via status polling, got %+v", finalStatus)
	}

	// 5. Launch another async task and verify Registry.Delete triggers CancelWorkspace cleanly.
	startRes2 := execSvc.Execute(ctx, "run_tests", map[string]any{
		"workspace_id":    "wt_async",
		"runner":          "go",
		"filter":          "TestAsyncSlow",
		"wait_seconds":    0,
		"timeout_seconds": 30,
	}, workspace.ModeExec)
	if startRes2.IsError {
		t.Fatalf("second async run_command failed: %s", startRes2.Text)
	}
	var started2 struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal([]byte(startRes2.Text), &started2)
	if err := reg.Delete("wt_async"); err != nil {
		t.Fatalf("Delete(wt_async) failed: %v", err)
	}
	if execSvc.tasks.RunningForWorkspace("wt_async") != "" {
		t.Fatal("expected Registry.Delete eviction hook to cancel running workspace task")
	}

	// 5. Verify BuildBwrapArgsWithCaches binds extra ReadOnlyCaches and /tmp write-cache env vars.
	bwrapArgs := BuildBwrapArgsWithCaches("/var/lib/graft/workspaces/wt_1", "/var/lib/graft/cache/gomod", []CacheMount{
		{HostDir: "/var/lib/graft/cache/uv", MountPath: "/var/lib/graft/cache/uv", EnvVar: "UV_CACHE_DIR"},
	}, []string{"pytest"})
	joined := strings.Join(bwrapArgs, " ")
	for _, want := range []string{
		"--ro-bind-try /var/lib/graft/cache/uv /var/lib/graft/cache/uv",
		"--setenv UV_CACHE_DIR /var/lib/graft/cache/uv",
		"--setenv NO_COLOR 1",
		"--setenv RUFF_CACHE_DIR /tmp/ruff",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("BuildBwrapArgsWithCaches missing %q in %q", want, joined)
		}
	}
}

func TestReadFileHugeUTF8SingleLineValid(t *testing.T) {
	wsDir := t.TempDir()
	// Single >48 KiB line of 3-byte UTF-8 runes to verify rune-boundary byte truncation.
	if err := os.WriteFile(filepath.Join(wsDir, "utf8.txt"), []byte(strings.Repeat("汉", 20000)), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_utf8", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	res := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_utf8",
		"path":         "utf8.txt",
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("read_file utf8.txt failed: %s", res.Text)
	}
	var parsed struct {
		Truncated bool   `json:"truncated"`
		Content   string `json:"content"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatal(err)
	}
	if !parsed.Truncated || !utf8.ValidString(parsed.Content) {
		t.Fatalf("expected valid UTF-8 truncated content, truncated=%v valid=%v", parsed.Truncated, utf8.ValidString(parsed.Content))
	}
}

func TestRunCommandSlotNotLeakedOnEarlyError(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	reg := workspace.NewRegistry()
	ws := workspace.Workspace{ID: "wt_slot", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeExec, Kind: workspace.KindSession}
	_ = reg.Register(ws)
	_ = reg.Register(workspace.Workspace{ID: "wt_slot_ok", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeExec, Kind: workspace.KindSession})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		MaxMode:            workspace.ModeExec,
		MaxExecConcurrency: 1,
		Capabilities:       toolspec.CapabilityPolicy{},
		UnsafeNoSandbox:    true,
		IsLoopbackListen:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// Downgrade wt_slot while holding lock after run_command acquires the sole exec slot.
	unlock := reg.Lock("wt_slot")
	done := make(chan CallResult, 1)
	go func() {
		done <- execSvc.Execute(context.Background(), "run_check", map[string]any{
			"workspace_id": "wt_slot",
			"tool":         "go",
			"targets":      []any{"version"},
			"wait_seconds": 0,
		}, workspace.ModeExec)
	}()

	time.Sleep(15 * time.Millisecond)
	ws.Mode = workspace.ModeRead
	if err := reg.Register(ws); err != nil {
		t.Fatal(err)
	}
	unlock()

	res := <-done
	if !res.IsError || !strings.Contains(res.Text, "permission denied") {
		t.Fatalf("expected permission denied after downgrade under lock, got %+v", res)
	}

	// Verify the sole concurrency slot was released and wt_slot_ok can run immediately.
	resOK := execSvc.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "wt_slot_ok",
		"tool":         "go",
		"targets":      []any{"version"},
	}, workspace.ModeExec)
	if resOK.IsError {
		t.Fatalf("exec slot leaked after early error: %s", resOK.Text)
	}
}

func TestRunCommandPrechecksPermissionBeforeSemaphoreWait(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_ro_fast", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		MaxMode:            workspace.ModeExec,
		MaxExecConcurrency: 1,
		Capabilities:       toolspec.CapabilityPolicy{},
		UnsafeNoSandbox:    true,
		IsLoopbackListen:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// Saturate the global semaphore slot.
	if !execSvc.execSem.TryAcquire() {
		t.Fatal("failed to saturate execSem")
	}
	defer execSvc.execSem.Release()

	start := time.Now()
	res := execSvc.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "wt_ro_fast",
		"tool":         "go",
		"targets":      []any{"version"},
		"wait_seconds": 5,
	}, workspace.ModeExec)
	elapsed := time.Since(start)
	if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected E_MODE_DENIED, got %+v", res)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("expected immediate permission failure instead of waiting on semaphore (%v)", elapsed)
	}
}

func TestRunCommandQuotaExceededDoesNotLeakTaskOrDeadlockClose(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)
	if err := os.WriteFile(filepath.Join(wsDir, "big.bin"), make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{
		ID:     "wt_quota_task",
		Repo:   "demo",
		Branch: "main",
		Root:   wsDir,
		Mode:   workspace.ModeExec,
		Kind:   workspace.KindSession,
	})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		MaxMode:            workspace.ModeExec,
		MaxExecConcurrency: 1,
		MaxWorkspaceBytes:  512,
		Capabilities:       toolspec.CapabilityPolicy{},
		UnsafeNoSandbox:    true,
		IsLoopbackListen:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	res := execSvc.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "wt_quota_task",
		"tool":         "go",
		"targets":      []any{"version"},
	}, workspace.ModeExec)
	if !res.IsError || res.Telemetry.ErrorCode != toolspec.ErrCodeQuotaExceeded {
		t.Fatalf("expected ErrCodeQuotaExceeded, got %+v", res)
	}
	if active := execSvc.RunningTask("wt_quota_task"); active != "" {
		t.Fatalf("expected active task cleared after quota failure, got %q", active)
	}

	// Ensure Close (CancelAll) completes without waiting on an orphaned task.done channel.
	closed := make(chan struct{})
	go func() {
		execSvc.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("execSvc.Close deadlocked after quota-exceeded run_command")
	}
}

func TestHeuristicOutlineBlockEndLines(t *testing.T) {
	pySrc := []byte(`class Store:
    def fetch_items(
        self,
        limit: int,
    ):
        if limit <= 0:
            return []
        return [1, 2]

def standalone():
    # comment kept inside block
    return "{not a brace}"
`)
	pySyms, _ := extractHeuristicOutline(".py", pySrc)
	if len(pySyms) != 3 {
		t.Fatalf("expected 3 python symbols, got %+v", pySyms)
	}
	// Store spans 1..8, fetch_items spans 2..8, standalone spans 10..12
	if pySyms[0].Name != "Store" || pySyms[0].StartLine != 1 || pySyms[0].EndLine != 8 {
		t.Fatalf("unexpected Python class Store span: %+v", pySyms[0])
	}
	if pySyms[1].Name != "fetch_items" || pySyms[1].StartLine != 2 || pySyms[1].EndLine != 8 {
		t.Fatalf("unexpected Python method fetch_items span: %+v", pySyms[1])
	}
	if pySyms[2].Name != "standalone" || pySyms[2].StartLine != 10 || pySyms[2].EndLine != 12 {
		t.Fatalf("unexpected Python standalone span: %+v", pySyms[2])
	}

	tsSrc := []byte(`export type ItemID = string

export class Service {
  constructor() {
    const s = "{ignored}"
  }
}

export function render(name: string): string {
  if (name) {
    return name
  }
  return "anon"
}

export const inline = () => { return 1 }
`)
	tsSyms, _ := extractHeuristicOutline(".ts", tsSrc)
	if len(tsSyms) != 4 {
		t.Fatalf("expected 4 TypeScript symbols, got %+v", tsSyms)
	}
	if tsSyms[0].Name != "ItemID" || tsSyms[0].StartLine != 1 || tsSyms[0].EndLine != 1 {
		t.Fatalf("unexpected TS unbraced type alias span: %+v", tsSyms[0])
	}
	if tsSyms[1].Name != "Service" || tsSyms[1].StartLine != 3 || tsSyms[1].EndLine != 7 {
		t.Fatalf("unexpected TS class Service span: %+v", tsSyms[1])
	}
	if tsSyms[2].Name != "render" || tsSyms[2].StartLine != 9 || tsSyms[2].EndLine != 14 {
		t.Fatalf("unexpected TS func render span: %+v", tsSyms[2])
	}
	if tsSyms[3].Name != "inline" || tsSyms[3].StartLine != 16 || tsSyms[3].EndLine != 16 {
		t.Fatalf("unexpected TS inline arrow span: %+v", tsSyms[3])
	}

	rsSrc := []byte(`pub struct Engine {
    port: u16,
}

impl Engine {
    pub fn start(
        &self,
    ) {
        let _x = "}";
    }
}
`)
	rsSyms, _ := extractHeuristicOutline(".rs", rsSrc)
	if len(rsSyms) != 3 {
		t.Fatalf("expected 3 Rust symbols, got %+v", rsSyms)
	}
	if rsSyms[0].StartLine != 1 || rsSyms[0].EndLine != 3 || rsSyms[1].StartLine != 5 || rsSyms[1].EndLine != 11 || rsSyms[2].StartLine != 6 || rsSyms[2].EndLine != 10 {
		t.Fatalf("unexpected Rust spans: %+v", rsSyms)
	}

	pyDocSrc := []byte("def documented():\n    \"\"\"\ncolumn zero example line (unclosed\n    def not_a_symbol():\n    \"\"\"\n    return 42\n\ndef after_doc():\n    return 1\n")
	pyDocSyms, _ := extractHeuristicOutline(".py", pyDocSrc)
	if len(pyDocSyms) != 2 {
		t.Fatalf("expected 2 python symbols ignoring docstring def/parens, got %+v", pyDocSyms)
	}
	if pyDocSyms[0].Name != "documented" || pyDocSyms[0].StartLine != 1 || pyDocSyms[0].EndLine != 6 {
		t.Fatalf("unexpected Python docstring function span: %+v", pyDocSyms[0])
	}
	if pyDocSyms[1].Name != "after_doc" || pyDocSyms[1].StartLine != 8 || pyDocSyms[1].EndLine != 9 {
		t.Fatalf("unexpected Python after_doc span: %+v", pyDocSyms[1])
	}
}

func TestListFilesOmitsDuplicateFilesKey(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)
	_ = os.WriteFile(filepath.Join(wsDir, "a.go"), []byte("package a\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "b.go"), []byte("package a\n"), 0o644)

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_lf", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	res := execSvc.Execute(context.Background(), "list_files", map[string]any{
		"workspace_id": "wt_lf",
		"entry_type":   "files",
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("list_files failed: %s", res.Text)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(res.Text), &doc); err != nil {
		t.Fatal(err)
	}
	if _, hasDup := doc["files"]; hasDup {
		t.Fatalf("list_files must not duplicate entries under 'files': %s", res.Text)
	}
	entries, ok := doc["entries"].([]any)
	if !ok || len(entries) < 2 {
		t.Fatalf("expected entries[] with >= 2 items, got %v", doc["entries"])
	}
}

func TestReadFileHasMoreAndExplicitRangeTruncatedSemantics(t *testing.T) {
	wsDir := t.TempDir()
	var lines300 strings.Builder
	for i := 1; i <= 300; i++ {
		fmt.Fprintf(&lines300, "line %d content\n", i)
	}
	_ = os.WriteFile(filepath.Join(wsDir, "doc.txt"), []byte(lines300.String()), 0o644)

	var lines550 strings.Builder
	for i := 1; i <= 550; i++ {
		fmt.Fprintf(&lines550, "big line %d content\n", i)
	}
	_ = os.WriteFile(filepath.Join(wsDir, "big.txt"), []byte(lines550.String()), 0o644)

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_hasmore", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Explicit small range within caps: truncated=false, has_more=true, next_start_line=21.
	page1 := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_hasmore",
		"path":         "doc.txt",
		"start_line":   1,
		"end_line":     20,
	}, workspace.ModeRead)
	if page1.IsError {
		t.Fatalf("read_file page1 failed: %s", page1.Text)
	}
	var p1 struct {
		EndLine       int  `json:"end_line"`
		TotalLines    int  `json:"total_lines"`
		Truncated     bool `json:"truncated"`
		HasMore       bool `json:"has_more"`
		NextStartLine int  `json:"next_start_line"`
	}
	_ = json.Unmarshal([]byte(page1.Text), &p1)
	if p1.EndLine != 20 || p1.TotalLines != 300 || p1.Truncated || !p1.HasMore || p1.NextStartLine != 21 {
		t.Fatalf("unexpected explicit paginated read result: %+v (%s)", p1, page1.Text)
	}

	// 2. Final page ending at EOF: truncated=false, has_more=false, next_start_line=0.
	lastPage := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_hasmore",
		"path":         "doc.txt",
		"start_line":   201,
		"end_line":     300,
	}, workspace.ModeRead)
	var pLast struct {
		EndLine       int  `json:"end_line"`
		Truncated     bool `json:"truncated"`
		HasMore       bool `json:"has_more"`
		NextStartLine int  `json:"next_start_line"`
	}
	_ = json.Unmarshal([]byte(lastPage.Text), &pLast)
	if pLast.EndLine != 300 || pLast.Truncated || pLast.HasMore || pLast.NextStartLine != 0 {
		t.Fatalf("unexpected EOF paginated read result: %+v", pLast)
	}

	// 3. Explicit range exceeding hardReadMaxLines (500): truncated=true AND has_more=true.
	overCap := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_hasmore",
		"path":         "big.txt",
		"start_line":   1,
		"end_line":     540,
	}, workspace.ModeRead)
	var pCap struct {
		EndLine       int  `json:"end_line"`
		Truncated     bool `json:"truncated"`
		HasMore       bool `json:"has_more"`
		NextStartLine int  `json:"next_start_line"`
	}
	_ = json.Unmarshal([]byte(overCap.Text), &pCap)
	if pCap.EndLine != 500 || !pCap.Truncated || !pCap.HasMore || pCap.NextStartLine != 501 {
		t.Fatalf("expected truncated+has_more at 500 cap, got %+v", pCap)
	}
}

func TestReadFileBatchFairWaterFillingNonStarvation(t *testing.T) {
	wsDir := t.TempDir()
	var bigBodies [6]string
	for f := 0; f < 6; f++ {
		var sb strings.Builder
		for l := 1; l <= 200; l++ {
			fmt.Fprintf(&sb, "file_%d line %d payload_for_waterfill_fairness_verification_padding\n", f, l)
		}
		bigBodies[f] = sb.String()
		_ = os.WriteFile(filepath.Join(wsDir, fmt.Sprintf("f%d.txt", f)), []byte(bigBodies[f]), 0o644)
	}
	_ = os.WriteFile(filepath.Join(wsDir, "small.txt"), []byte("a\nb\nc\n"), 0o644)

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_wf", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	// A. 6 x 200-line files (total 1200 lines > 500 cap): every file gets fair ~83-84 lines, NONE starved.
	batchRes := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_wf",
		"files": []any{
			map[string]any{"path": "f0.txt"},
			map[string]any{"path": "f1.txt"},
			map[string]any{"path": "f2.txt"},
			map[string]any{"path": "f3.txt"},
			map[string]any{"path": "f4.txt"},
			map[string]any{"path": "f5.txt"},
		},
	}, workspace.ModeRead)
	if batchRes.IsError {
		t.Fatalf("batch read failed: %s", batchRes.Text)
	}
	var out struct {
		Truncated bool `json:"truncated"`
		Files     []struct {
			Path          string `json:"path"`
			StartLine     int    `json:"start_line"`
			EndLine       int    `json:"end_line"`
			TotalLines    int    `json:"total_lines"`
			Truncated     bool   `json:"truncated"`
			HasMore       *bool  `json:"has_more"`
			NextStartLine int    `json:"next_start_line"`
			Content       string `json:"content"`
		} `json:"files"`
	}
	if err := json.Unmarshal([]byte(batchRes.Text), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Truncated || len(out.Files) != 6 {
		t.Fatalf("expected truncated 6-entry batch output, got truncated=%v len=%d", out.Truncated, len(out.Files))
	}
	totalLines := 0
	totalContentBytes := 0
	for idx, ent := range out.Files {
		linesGot := ent.EndLine - ent.StartLine + 1
		totalLines += linesGot
		totalContentBytes += len(ent.Content)
		if ent.Content == "" || linesGot < 80 {
			t.Fatalf("entry[%d] (%s) starved: linesGot=%d contentLen=%d", idx, ent.Path, linesGot, len(ent.Content))
		}
		if ent.HasMore == nil || !*ent.HasMore || !ent.Truncated || ent.NextStartLine != ent.EndLine+1 {
			t.Fatalf("entry[%d] (%s) unexpected pagination metadata: %+v", idx, ent.Path, ent)
		}
	}
	if totalLines > hardReadMaxLines || totalContentBytes > hardReadMaxBytes {
		t.Fatalf("batch exceeded global budget: lines=%d bytes=%d", totalLines, totalContentBytes)
	}

	// B. Mixed small + large + missing file: small gets 100%, large gets surplus, missing returns entry error cleanly.
	mixedRes := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_wf",
		"files": []any{
			map[string]any{"path": "f0.txt", "start_line": 1, "end_line": 500},
			map[string]any{"path": "small.txt", "start_line": 1, "end_line": 10},
			map[string]any{"path": "missing.txt"},
		},
	}, workspace.ModeRead)
	if mixedRes.IsError {
		t.Fatalf("mixed batch read failed: %s", mixedRes.Text)
	}
	var mixOut struct {
		Files []struct {
			Path      string `json:"path"`
			EndLine   int    `json:"end_line"`
			Truncated bool   `json:"truncated"`
			HasMore   *bool  `json:"has_more"`
			Error     string `json:"error"`
		} `json:"files"`
	}
	_ = json.Unmarshal([]byte(mixedRes.Text), &mixOut)
	if mixOut.Files[0].EndLine != 200 || mixOut.Files[0].Truncated {
		t.Fatalf("expected f0 to get full surplus (200 lines), got %+v", mixOut.Files[0])
	}
	if mixOut.Files[1].EndLine != 3 || mixOut.Files[1].Truncated || mixOut.Files[1].HasMore == nil || *mixOut.Files[1].HasMore {
		t.Fatalf("expected small.txt untruncated EOF, got %+v", mixOut.Files[1])
	}
	if mixOut.Files[2].Error == "" {
		t.Fatalf("expected missing.txt per-entry error, got %+v", mixOut.Files[2])
	}
}

func TestEditFileIncludeDiffFalseAcrossModes(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_nodiff", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeWrite, Kind: workspace.KindSession})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeWrite})
	if err != nil {
		t.Fatal(err)
	}

	// 1. create_content with include_diff=false.
	cr := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id":   "wt_nodiff",
		"path":           "gen.go",
		"create_content": "package demo\n\nfunc Gen() int { return 7 }\n",
		"include_diff":   false,
	}, workspace.ModeWrite)
	if cr.IsError || strings.Contains(cr.Text, `"auto_diff"`) || cr.Telemetry.Truncated {
		t.Fatalf("create with include_diff=false unexpected result: err=%v text=%s", cr.IsError, cr.Text)
	}

	// 2. single-file patch with include_diff=false.
	pr := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id": "wt_nodiff",
		"path":         "gen.go",
		"edits": []any{
			map[string]any{"old_text": "return 7", "new_text": "return 8"},
		},
		"include_diff": false,
	}, workspace.ModeWrite)
	if pr.IsError || strings.Contains(pr.Text, `"auto_diff"`) {
		t.Fatalf("patch with include_diff=false unexpected result: err=%v text=%s", pr.IsError, pr.Text)
	}

	// 3. batch_edits with include_diff=false.
	br := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id": "wt_nodiff",
		"include_diff": false,
		"batch_edits": []any{
			map[string]any{"path": "extra.txt", "create_content": "hello\n"},
			map[string]any{"path": "gen.go", "edits": []any{map[string]any{"old_text": "return 8", "new_text": "return 9"}}},
		},
	}, workspace.ModeWrite)
	if br.IsError || strings.Contains(br.Text, `"auto_diff"`) {
		t.Fatalf("batch_edits with include_diff=false unexpected result: err=%v text=%s", br.IsError, br.Text)
	}

	// 4. rename + delete with include_diff=false.
	rr := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id": "wt_nodiff",
		"path":         "extra.txt",
		"rename_to":    "extra2.txt",
		"include_diff": false,
	}, workspace.ModeWrite)
	if rr.IsError || strings.Contains(rr.Text, `"auto_diff"`) {
		t.Fatalf("rename with include_diff=false unexpected result: err=%v text=%s", rr.IsError, rr.Text)
	}
	dr := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id": "wt_nodiff",
		"path":         "extra2.txt",
		"delete":       true,
		"include_diff": false,
	}, workspace.ModeWrite)
	if dr.IsError || strings.Contains(dr.Text, `"auto_diff"`) {
		t.Fatalf("delete with include_diff=false unexpected result: err=%v text=%s", dr.IsError, dr.Text)
	}
}

func TestRunCommandBusyTaskBriefWaitAndExplicitZeroFastFail(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_busywait", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeExec, Kind: workspace.KindSession})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		MaxMode:            workspace.ModeExec,
		MaxExecConcurrency: 1,
		Capabilities:       toolspec.CapabilityPolicy{},
		UnsafeNoSandbox:    true,
		IsLoopbackListen:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// 1. Reserve a short-lived synthetic in-flight task (finishes after 150ms) and test both wait_seconds=0 and default wait.
	taskCtx, cancel := context.WithCancel(context.Background())
	fakeTask, busyID, rErr := execSvc.tasks.Reserve("wt_busywait", []string{"go", "test"}, cancel)
	if rErr != nil || busyID != "" {
		t.Fatalf("Reserve synthetic task: busy=%q err=%v", busyID, rErr)
	}

	// Explicit wait_seconds=0 must STILL fail fast immediately with E_BUSY_TASK.
	fastFail := execSvc.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "wt_busywait",
		"tool":         "go",
		"targets":      []any{"version"},
		"wait_seconds": 0,
	}, workspace.ModeExec)
	if !fastFail.IsError || fastFail.Telemetry.ErrorCode != toolspec.ErrCodeBusyTask {
		cancel()
		execSvc.tasks.Complete(fakeTask, commandExecResult{}, nil)
		t.Fatalf("expected immediate E_BUSY_TASK with wait_seconds=0, got %+v", fastFail)
	}

	// Complete the in-flight task after 150ms; concurrent default-wait run_check should wait cleanly and succeed.
	time.AfterFunc(150*time.Millisecond, func() {
		cancel()
		execSvc.tasks.Complete(fakeTask, commandExecResult{ExitCode: 0}, nil)
	})
	_ = taskCtx

	queuedRes := execSvc.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "wt_busywait",
		"tool":         "go",
		"targets":      []any{"version"},
	}, workspace.ModeExec)
	if queuedRes.IsError {
		t.Fatalf("expected default-wait run_check to wait for 150ms task and succeed, got: %s", queuedRes.Text)
	}
	if queuedRes.Telemetry.QueueWaitMS < 80 {
		t.Fatalf("expected QueueWaitMS >= 80ms after waiting for busy task, got %d", queuedRes.Telemetry.QueueWaitMS)
	}

	// 2. When a task runs longer than caller's wait_seconds=1, return E_BUSY_TASK promptly and leave slot free afterwards.
	_, cancelLong := context.WithCancel(context.Background())
	longTask, busyID2, rErr2 := execSvc.tasks.Reserve("wt_busywait", []string{"go", "test"}, cancelLong)
	if rErr2 != nil || busyID2 != "" {
		t.Fatalf("Reserve long task: busy=%q err=%v", busyID2, rErr2)
	}
	timeoutFail := execSvc.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "wt_busywait",
		"tool":         "go",
		"targets":      []any{"version"},
		"wait_seconds": 1,
	}, workspace.ModeExec)
	if !timeoutFail.IsError || timeoutFail.Telemetry.ErrorCode != toolspec.ErrCodeBusyTask {
		t.Fatalf("expected E_BUSY_TASK after bounded 1s wait, got %+v", timeoutFail)
	}
	cancelLong()
	execSvc.tasks.Complete(longTask, commandExecResult{ExitCode: 0}, nil)

	afterOK := execSvc.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "wt_busywait",
		"tool":         "go",
		"targets":      []any{"version"},
	}, workspace.ModeExec)
	if afterOK.IsError {
		t.Fatalf("expected post-busy run_command to succeed with no slot leak, got: %s", afterOK.Text)
	}

	// 3. Concurrent LookupRunningForWorkspace vs Complete on sourceWSID tasks must remain race-free under -race.
	for i := 0; i < 8; i++ {
		_, cSrc := context.WithCancel(context.Background())
		srcTask, srcBusy, sErr := execSvc.tasks.ReserveWithSource("ssh:wt_busywait", "wt_busywait", []string{"ssh"}, cSrc)
		if sErr != nil || srcBusy != "" {
			t.Fatalf("ReserveWithSource failed: busy=%q err=%v", srcBusy, sErr)
		}
		doneLookup := make(chan struct{})
		go func() {
			defer close(doneLookup)
			for j := 0; j < 20; j++ {
				_, _ = execSvc.tasks.LookupRunningForWorkspace("wt_busywait")
			}
		}()
		cSrc()
		execSvc.tasks.Complete(srcTask, commandExecResult{ExitCode: 0}, nil)
		<-doneLookup
	}
}

func TestRunCommandUnifiedWaitBudgetAcrossBusyAndSlotWait(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_unified_wait", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeExec, Kind: workspace.KindSession})

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:           reg,
		MaxMode:            workspace.ModeExec,
		MaxExecConcurrency: 1,
		Capabilities:       toolspec.CapabilityPolicy{},
		UnsafeNoSandbox:    true,
		IsLoopbackListen:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// 1. Hold both a running workspace task (released at 300ms) AND the global exec slot (held until call returns).
	// With wait_seconds=1, waiting on busy task consumes ~300ms so slot wait gets only ~700ms and fails E_EXEC_SLOTS_FULL
	// rather than stacking a second full 1s slot wait on top of busy wait.
	_, cancelBusy := context.WithCancel(context.Background())
	busyTask, bID, rErr := execSvc.tasks.Reserve("wt_unified_wait", []string{"go", "test"}, cancelBusy)
	if rErr != nil || bID != "" {
		t.Fatalf("Reserve busy task: busy=%q err=%v", bID, rErr)
	}
	if !execSvc.execSem.TryAcquire() {
		t.Fatal("failed to saturate execSem")
	}
	var slotReleased atomic.Bool
	defer func() {
		if slotReleased.CompareAndSwap(false, true) {
			execSvc.execSem.Release()
		}
	}()
	time.AfterFunc(300*time.Millisecond, func() {
		cancelBusy()
		execSvc.tasks.Complete(busyTask, commandExecResult{ExitCode: 0}, nil)
	})

	start := time.Now()
	slotFail := execSvc.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "wt_unified_wait",
		"tool":         "go",
		"targets":      []any{"version"},
		"wait_seconds": 1,
	}, workspace.ModeExec)
	elapsed := time.Since(start)
	if !slotFail.IsError || slotFail.Telemetry.ErrorCode != toolspec.ErrCodeExecSlotsFull {
		t.Fatalf("expected E_EXEC_SLOTS_FULL after unified 1s budget, got err=%v code=%s text=%s", slotFail.IsError, slotFail.Telemetry.ErrorCode, slotFail.Text)
	}
	if elapsed < 800*time.Millisecond || elapsed > 2500*time.Millisecond {
		t.Fatalf("expected unified ~1s wait budget across busy+slot waits, got %s", elapsed)
	}

	// 2. When busy finishes at 120ms and slot clears at 250ms under wait_seconds=3, command succeeds cleanly.
	_, cancelBusy2 := context.WithCancel(context.Background())
	busyTask2, bID2, rErr2 := execSvc.tasks.Reserve("wt_unified_wait", []string{"go", "test"}, cancelBusy2)
	if rErr2 != nil || bID2 != "" {
		t.Fatalf("Reserve second busy task: busy=%q err=%v", bID2, rErr2)
	}
	time.AfterFunc(120*time.Millisecond, func() {
		cancelBusy2()
		execSvc.tasks.Complete(busyTask2, commandExecResult{ExitCode: 0}, nil)
	})
	time.AfterFunc(250*time.Millisecond, func() {
		if slotReleased.CompareAndSwap(false, true) {
			execSvc.execSem.Release()
		}
	})

	okRes := execSvc.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "wt_unified_wait",
		"tool":         "go",
		"targets":      []any{"version"},
		"wait_seconds": 3,
	}, workspace.ModeExec)
	if okRes.IsError {
		t.Fatalf("expected command to succeed within shared 3s budget, got: %s", okRes.Text)
	}
}
