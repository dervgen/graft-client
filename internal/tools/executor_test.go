package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func initTestGitRepo(t *testing.T, dir string) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=test@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package demo\n\nfunc Greet() string {\n\treturn \"hello\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main_test.go"), []byte("package demo\n\nimport \"testing\"\n\nfunc TestGreet(t *testing.T) {\n\tif Greet() != \"hello\" {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "go.mod", "main.go", "main_test.go")
	run("commit", "-m", "initial commit")
}

func TestExecutorReadSearchGitAndEdit(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	// Add sensitive files and dirty changes that must remain hidden or tracked properly.
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("API_KEY=do_not_leak\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "client_secret.json"), []byte(`{"secret":"nope"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "long.txt"), []byte(strings.Repeat("x", 400)+"NEEDLE_END\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:     "wt_read",
		Repo:   "demo",
		Branch: "main",
		Root:   wsDir,
		Mode:   workspace.ModeRead,
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:     "wt_write",
		Repo:   "demo",
		Branch: "main",
		Root:   wsDir,
		Mode:   workspace.ModeWrite,
		Kind:   workspace.KindSession,
	}); err != nil {
		t.Fatal(err)
	}

	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		MaxMode:  workspace.ModeExec,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. list_files must exclude .git and sensitive files.
	res := execSvc.Execute(ctx, "list_files", map[string]any{"workspace_id": "wt_read"}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("list_files unexpected error: %s", res.Text)
	}
	if strings.Contains(res.Text, ".env") || strings.Contains(res.Text, "client_secret") || strings.Contains(res.Text, ".git") {
		t.Fatalf("list_files leaked sensitive or .git path: %s", res.Text)
	}
	if !strings.Contains(res.Text, "main.go") {
		t.Fatalf("list_files missing main.go: %s", res.Text)
	}

	// 2. read_file succeeds on main.go and blocks .env.
	res = execSvc.Execute(ctx, "read_file", map[string]any{"workspace_id": "wt_read", "path": "main.go", "start_line": 1, "end_line": 5}, workspace.ModeExec)
	if res.IsError || !strings.Contains(res.Text, "3: func Greet()") {
		t.Fatalf("read_file main.go unexpected output: %+v", res)
	}
	res = execSvc.Execute(ctx, "read_file", map[string]any{"workspace_id": "wt_read", "path": ".env"}, workspace.ModeExec)
	if !res.IsError {
		t.Fatalf("read_file(.env) should fail with isError=true")
	}

	// 3. search_text excludes .env and truncates long matching lines at 300 runes.
	res = execSvc.Execute(ctx, "search_text", map[string]any{"workspace_id": "wt_read", "query": "do_not_leak"}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("search_text unexpected error: %s", res.Text)
	}
	if strings.Contains(res.Text, "do_not_leak") {
		t.Fatalf("search_text leaked .env content: %s", res.Text)
	}
	res = execSvc.Execute(ctx, "search_text", map[string]any{"workspace_id": "wt_read", "query": "xxxx"}, workspace.ModeExec)
	if res.IsError || !strings.Contains(res.Text, "long.txt") || strings.Contains(res.Text, "NEEDLE_END") {
		t.Fatalf("search_text line truncation mismatch: %s", res.Text)
	}

	// 4. edit_file denied on ModeRead, works on ModeWrite, fails on ambiguous/missing old_text.
	res = execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_read",
		"path":         "main.go",
		"edits":        []any{map[string]any{"old_text": "hello", "new_text": "world"}},
	}, workspace.ModeExec)
	if !res.IsError {
		t.Fatal("edit_file must be denied on ModeRead workspace")
	}

	// Also denied when caller token ceiling is ModeRead even on ModeWrite workspace.
	res = execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_write",
		"path":         "main.go",
		"edits":        []any{map[string]any{"old_text": "hello", "new_text": "world"}},
	}, workspace.ModeRead)
	if !res.IsError {
		t.Fatal("edit_file must be denied when caller scope ceiling is read")
	}

	// Ambiguous match (>1) returns line numbers.
	res = execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_write",
		"path":         "main.go",
		"edits":        []any{map[string]any{"old_text": "\n", "new_text": " "}},
	}, workspace.ModeExec)
	if !res.IsError || !strings.Contains(res.Text, "matched") {
		t.Fatalf("expected ambiguous match error, got %+v", res)
	}

	// Exact unique replacement succeeds.
	res = execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_write",
		"path":         "main.go",
		"edits":        []any{map[string]any{"old_text": `return "hello"`, "new_text": `return "graft"`}},
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("edit_file valid edit failed: %s", res.Text)
	}

	// create_content creates a new file and rejects existing file.
	res = execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id":   "wt_write",
		"path":           "notes/todo.txt",
		"create_content": "created safely\n",
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("create_content failed: %s", res.Text)
	}
	res = execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id":   "wt_write",
		"path":           "notes/todo.txt",
		"create_content": "overwrite attempt",
	}, workspace.ModeExec)
	if !res.IsError {
		t.Fatal("create_content must fail when file already exists")
	}

	// 5. git_inspect shows modified main.go without leaking .env.
	res = execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_read",
		"action":       "diff",
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("git_inspect diff failed: %s", res.Text)
	}
	if !strings.Contains(res.Text, "graft") || strings.Contains(res.Text, "API_KEY") {
		t.Fatalf("git_inspect diff unexpected output: %s", res.Text)
	}

	// Reject flag injection in base_ref.
	res = execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_read",
		"action":       "diff",
		"base_ref":     "--output=/tmp/pwn",
	}, workspace.ModeExec)
	if !res.IsError {
		t.Fatal("git_inspect must reject flag-like base_ref")
	}
}

func TestReadFileCaps500LinesAnd48KiB(t *testing.T) {
	wsDir := t.TempDir()
	var sb strings.Builder
	for i := 1; i <= 550; i++ {
		sb.WriteString("line content padding here\n")
	}
	if err := os.WriteFile(filepath.Join(wsDir, "many.txt"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("A"), 56*1024)
	if err := os.WriteFile(filepath.Join(wsDir, "bigline.txt"), big, 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_cap", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	res := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_cap",
		"path":         "many.txt",
		"start_line":   1,
		"end_line":     540,
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("read_file many.txt failed: %s", res.Text)
	}
	var parsed struct {
		EndLine    int  `json:"end_line"`
		TotalLines int  `json:"total_lines"`
		Truncated  bool `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.EndLine != 500 || parsed.TotalLines != 550 || !parsed.Truncated {
		t.Fatalf("unexpected line cap result: %+v", parsed)
	}

	resBig := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_cap",
		"path":         "bigline.txt",
	}, workspace.ModeRead)
	if resBig.IsError {
		t.Fatalf("read_file bigline failed: %s", resBig.Text)
	}
	if len(resBig.Text) > hardReadMaxBytes+1024 {
		t.Fatalf("read_file bigline exceeded 48KiB budget: %d", len(resBig.Text))
	}
}

func TestBuildBwrapArgsAndHeadTailTruncation(t *testing.T) {
	args := BuildBwrapArgs("/var/lib/graft/workspaces/wt_1", "/var/lib/graft/cache/gomod", []string{"go", "test", "./..."})
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--die-with-parent",
		"--unshare-all",
		"--size 10737418240 --tmpfs /tmp",
		"--clearenv",
		"--bind /var/lib/graft/workspaces/wt_1 /work",
		"--ro-bind-try /var/lib/graft/cache/gomod /var/lib/graft/cache/gomod",
		"--setenv GOPROXY off",
		"--setenv PIP_NO_INDEX 1",
		"-- go test ./...",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("BuildBwrapArgs missing %q in %q", want, joined)
		}
	}
	if strings.Contains(joined, "/var/lib/graft/state") {
		t.Fatalf("BuildBwrapArgs must never expose state dir: %q", joined)
	}

	head := bytes.Repeat([]byte("H"), 9000)
	mid := bytes.Repeat([]byte("M"), 20000)
	tail := bytes.Repeat([]byte("T"), 25000)
	full := append(append(head, mid...), tail...)
	out, truncated := TruncateHeadTail(full, MaxCommandOutputBytes)
	if !truncated {
		t.Fatal("expected truncation")
	}
	if len(out) > MaxCommandOutputBytes {
		t.Fatalf("truncated length %d > %d", len(out), MaxCommandOutputBytes)
	}
	if !strings.HasPrefix(out, strings.Repeat("H", 4096)) || !strings.HasSuffix(out, strings.Repeat("T", 4096)) {
		t.Fatal("head/tail markers not preserved")
	}

	// Verify streaming headTailBuffer preserves exact tail beyond 512 KiB and respects UTF-8 boundaries.
	stream := newHeadTailBuffer(MaxCommandOutputBytes, HeadKeepBytes, TailKeepBytes)
	_, _ = stream.Write([]byte("HEAD_START\n"))
	_, _ = stream.Write(bytes.Repeat([]byte("M"), 900*1024))
	_, _ = stream.Write([]byte("\nFINAL_FAILURE_STACKTRACE_TAIL\n"))
	streamOut, streamTrunc := stream.Render()
	if !streamTrunc {
		t.Fatal("expected streaming buffer truncation")
	}
	if len(streamOut) > MaxCommandOutputBytes {
		t.Fatalf("streaming output len %d > %d", len(streamOut), MaxCommandOutputBytes)
	}
	if !strings.HasPrefix(streamOut, "HEAD_START\n") || !strings.Contains(streamOut, "FINAL_FAILURE_STACKTRACE_TAIL") {
		t.Fatalf("streaming buffer dropped head or >512KiB tail")
	}

	// UTF-8 boundary check: 3-byte runes ('中') across head and tail boundaries must never produce invalid UTF-8.
	utfData := bytes.Repeat([]byte("中"), 20000) // 60,000 bytes
	utfOut, utfTrunc := TruncateHeadTail(utfData, MaxCommandOutputBytes)
	if !utfTrunc || !utf8.ValidString(utfOut) {
		t.Fatalf("TruncateHeadTail split UTF-8 rune boundary: trunc=%v valid=%v", utfTrunc, utf8.ValidString(utfOut))
	}
}

func TestRunCommandSandboxEnforcementAndLocalGoTest(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_exec", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeExec, Kind: workspace.KindSession})

	// Fail-closed when UnsafeNoSandbox is false on non-Linux.
	strictExec, err := NewExecutor(ExecutorConfig{
		Registry:         reg,
		MaxMode:          workspace.ModeExec,
		Capabilities:     toolspec.CapabilityPolicy{},
		UnsafeNoSandbox:  false,
		IsLoopbackListen: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Disallowed shell binary must always fail.
	res := strictExec.Execute(context.Background(), "run_check", map[string]any{
		"workspace_id": "wt_exec",
		"tool":         "bash",
		"targets":      []any{"echo"},
	}, workspace.ModeExec)
	if !res.IsError || (!strings.Contains(res.Text, "allowlist") && !strings.Contains(res.Text, "category")) {
		t.Fatalf("expected allowlist/category error, got %+v", res)
	}

	if runtime.GOOS != "linux" {
		resStrict := strictExec.Execute(context.Background(), "run_check", map[string]any{
			"workspace_id": "wt_exec",
			"tool":         "go",
			"targets":      []any{"version"},
		}, workspace.ModeExec)
		if !resStrict.IsError || !strings.Contains(resStrict.Text, "allow_unsandboxed_exec=true") {
			t.Fatalf("expected non-Linux strict mode to refuse run_check without --unsafe-no-sandbox, got %+v", resStrict)
		}
	}

	// Unsafe local mode on loopback succeeds with go test ./... and reports exit_code=1 on failing test.
	localExec, err := NewExecutor(ExecutorConfig{
		Registry:         reg,
		MaxMode:          workspace.ModeExec,
		Capabilities:     toolspec.CapabilityPolicy{},
		UnsafeNoSandbox:  true,
		IsLoopbackListen: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	resOK := localExec.Execute(context.Background(), "run_tests", map[string]any{
		"workspace_id": "wt_exec",
		"runner":       "go",
	}, workspace.ModeExec)
	if resOK.IsError {
		t.Fatalf("local go test failed: %s", resOK.Text)
	}

	// Introduce test failure and confirm IsError=true with exit_code != 0.
	if err := os.WriteFile(filepath.Join(wsDir, "main.go"), []byte("package demo\n\nfunc Greet() string {\n\treturn \"broken\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resFail := localExec.Execute(context.Background(), "run_tests", map[string]any{
		"workspace_id": "wt_exec",
		"runner":       "go",
	}, workspace.ModeExec)
	if !resFail.IsError || !strings.Contains(resFail.Text, `"exit_code": 1`) {
		t.Fatalf("expected failing go test to set IsError=true and exit_code=1, got %+v", resFail)
	}

	// Verify command timeout triggers timed_out=true and IsError=true without hanging.
	slowTest := `package demo

import (
	"testing"
	"time"
)

func TestSlow(t *testing.T) {
	time.Sleep(4 * time.Second)
}
`
	if err := os.WriteFile(filepath.Join(wsDir, "slow_test.go"), []byte(slowTest), 0o644); err != nil {
		t.Fatal(err)
	}
	startTimeout := time.Now()
	resTimeout := localExec.Execute(context.Background(), "run_tests", map[string]any{
		"workspace_id":    "wt_exec",
		"runner":          "go",
		"filter":          "TestSlow",
		"timeout_seconds": 1,
	}, workspace.ModeExec)
	elapsed := time.Since(startTimeout)
	if !resTimeout.IsError || !strings.Contains(resTimeout.Text, `"timed_out": true`) {
		t.Fatalf("expected timed_out=true and IsError=true, got %+v", resTimeout)
	}
	if elapsed > 8*time.Second {
		t.Fatalf("timeout command took too long to terminate: %v", elapsed)
	}
}

func TestNestedSecretsAndGlobDoubleStarExclusion(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	nested := map[string]string{
		"internal/pkg/service.go":     "package pkg\nconst Needle = \"FOUND_OK\"\n",
		"internal/pkg/deep/helper.go": "package deep\nconst Needle2 = \"FOUND_DEEP\"\n",
		"sub/.env":                    "NESTED_SECRET=do_not_leak_nested_env\n",
		"sub/.ENV.prod":               "CASE_SECRET=do_not_leak_case_env\n",
		"certs/Server.KEY":            "KEY_SECRET=do_not_leak_key\n",
		"deploy/Client_Secret.yaml":   "YAML_SECRET=do_not_leak_yaml\n",
		"my_secret_dir/notes.txt":     "DIR_SECRET=do_not_leak_dir\n",
	}
	for rel, body := range nested {
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_sec", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeWrite, Kind: workspace.KindSession})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. list_files with mid-path ** glob finds deep Go files and hides all nested secrets.
	resList := execSvc.Execute(ctx, "list_files", map[string]any{
		"workspace_id": "wt_sec",
		"glob":         "internal/**/*.go",
	}, workspace.ModeExec)
	if resList.IsError {
		t.Fatalf("list_files failed: %s", resList.Text)
	}
	if !strings.Contains(resList.Text, "internal/pkg/service.go") || !strings.Contains(resList.Text, "internal/pkg/deep/helper.go") {
		t.Fatalf("mid-path ** glob missed nested files: %s", resList.Text)
	}

	resAll := execSvc.Execute(ctx, "list_files", map[string]any{"workspace_id": "wt_sec"}, workspace.ModeExec)
	if resAll.IsError {
		t.Fatalf("list_files all failed: %s", resAll.Text)
	}
	for _, leak := range []string{".env", ".ENV", "Server.KEY", "Client_Secret", "my_secret_dir"} {
		if strings.Contains(resAll.Text, leak) {
			t.Fatalf("list_files leaked nested secret %q: %s", leak, resAll.Text)
		}
	}

	// 2. search_text Go fallback excludes all nested secrets and honors mid-path ** glob.
	matches, trunc, err := searchWithGoRootScoped(ctx, wsDir, ".", "do_not_leak", "", nil, nil, false, 50)
	if err != nil || trunc || len(matches) != 0 {
		t.Fatalf("searchWithGoRootScoped leaked nested secrets: matches=%+v err=%v", matches, err)
	}
	matches, _, err = searchWithGoRootScoped(ctx, wsDir, ".", "FOUND_", "internal/**/*.go", nil, nil, false, 50)
	if err != nil || len(matches) != 2 {
		t.Fatalf("searchWithGoRootScoped mid-path ** glob got %+v, err=%v", matches, err)
	}

	// Also verify search_text tool path (uses rg if installed, Go fallback otherwise).
	resSearch := execSvc.Execute(ctx, "search_text", map[string]any{
		"workspace_id": "wt_sec",
		"query":        "do_not_leak",
	}, workspace.ModeExec)
	if resSearch.IsError {
		t.Fatalf("search_text failed: %s", resSearch.Text)
	}
	if strings.Contains(resSearch.Text, "do_not_leak") {
		t.Fatalf("search_text leaked nested secret: %s", resSearch.Text)
	}

	// 3. git_inspect status and diff must not leak nested/mixed-case secrets.
	resStatus := execSvc.Execute(ctx, "git_inspect", map[string]any{
		"workspace_id": "wt_sec",
		"action":       "status",
	}, workspace.ModeExec)
	if resStatus.IsError {
		t.Fatalf("git_inspect status failed: %s", resStatus.Text)
	}
	for _, leak := range []string{".env", ".ENV", "Server.KEY", "Client_Secret", "my_secret_dir"} {
		if strings.Contains(resStatus.Text, leak) {
			t.Fatalf("git_inspect status leaked nested secret %q: %s", leak, resStatus.Text)
		}
	}

	// 4. create_content rejects payload exceeding maxEditableBytes.
	resTooBig := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id":   "wt_sec",
		"path":           "huge.txt",
		"create_content": strings.Repeat("A", maxEditableBytes+1),
	}, workspace.ModeExec)
	if !resTooBig.IsError || !strings.Contains(resTooBig.Text, "size limit") {
		t.Fatalf("expected create_content size limit error, got %+v", resTooBig)
	}
}

func TestPermissionReCheckUnderWorkspaceLock(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	reg := workspace.NewRegistry()
	ws := workspace.Workspace{ID: "wt_lock", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeWrite, Kind: workspace.KindSession}
	if err := reg.Register(ws); err != nil {
		t.Fatal(err)
	}
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec})
	if err != nil {
		t.Fatal(err)
	}

	// Hold workspace lock, spawn edit_file, then downgrade mode to ModeRead before releasing lock.
	unlock := reg.Lock("wt_lock")
	done := make(chan CallResult, 1)
	go func() {
		done <- execSvc.Execute(context.Background(), "edit_file", map[string]any{
			"workspace_id": "wt_lock",
			"path":         "main.go",
			"edits":        []any{map[string]any{"old_text": "hello", "new_text": "world"}},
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
		t.Fatalf("expected edit_file to fail after workspace downgraded under lock, got %+v", res)
	}
}

func TestLinuxBwrapIsolatesSiblingsAndNetwork(t *testing.T) {
	skipIfBwrapNamespacesUnavailable(t)

	baseDir := t.TempDir()
	wsDir := filepath.Join(baseDir, "ws_target")
	siblingDir := filepath.Join(baseDir, "ws_sibling")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(siblingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	siblingSecret := filepath.Join(siblingDir, "secret.txt")
	if err := os.WriteFile(siblingSecret, []byte("SIBLING_DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	initTestGitRepo(t, wsDir)

	// Start a local listener on 127.0.0.1 to prove bwrap --unshare-all blocks even loopback host sockets.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	probeTest := fmt.Sprintf(`package demo

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestIsolation(t *testing.T) {
	if _, err := os.ReadFile(%q); err == nil {
		t.Fatal("sandbox read sibling workspace file!")
	}
	conn, err := net.DialTimeout("tcp", %q, 500*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("sandbox reached host network socket!")
	}
}
`, siblingSecret, ln.Addr().String())
	if err := os.WriteFile(filepath.Join(wsDir, "isolation_test.go"), []byte(probeTest), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_bwrap", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeExec, Kind: workspace.KindSession})
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:        reg,
		MaxMode:         workspace.ModeExec,
		UnsafeNoSandbox: false,
		Capabilities:    toolspec.CapabilityPolicy{},
	})
	if err != nil {
		t.Fatal(err)
	}

	res := execSvc.Execute(context.Background(), "run_tests", map[string]any{
		"workspace_id": "wt_bwrap",
		"runner":       "go",
		"filter":       "TestIsolation",
	}, workspace.ModeExec)
	if res.IsError {
		t.Fatalf("bwrap isolation test failed: %s", res.Text)
	}
}

func TestGitInspectDiffTruncation48KiB(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)

	var bigDiff strings.Builder
	for i := 0; i < 1500; i++ {
		bigDiff.WriteString("// padding line for a large diff beyond forty-eight kilobytes in size\n")
	}
	if err := os.WriteFile(filepath.Join(wsDir, "main.go"), []byte("package demo\n"+bigDiff.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_diff", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	res := execSvc.Execute(context.Background(), "git_inspect", map[string]any{
		"workspace_id": "wt_diff",
		"action":       "diff",
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("git_inspect diff failed: %s", res.Text)
	}
	var parsed struct {
		Truncated bool   `json:"truncated"`
		Output    string `json:"output"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatal(err)
	}
	if !parsed.Truncated || !strings.Contains(parsed.Output, "diff_stat") {
		t.Fatalf("expected truncated=true and diff_stat guidance, got truncated=%v len=%d", parsed.Truncated, len(parsed.Output))
	}
}

func TestBwrapReadOnlyDotGitAndGlobBacktrackingGuard(t *testing.T) {
	wsRoot := t.TempDir()
	// Without .git on disk, bwrap must mount an isolated tmpfs at /work/.git so sandboxed code cannot create host .git/config.
	missingGitArgs := BuildBwrapArgs(wsRoot, "", []string{"go", "test", "./..."})
	if !strings.Contains(strings.Join(missingGitArgs, " "), "--tmpfs /work/.git") {
		t.Fatalf("expected isolated tmpfs for missing .git, got %v", missingGitArgs)
	}
	if err := os.Mkdir(filepath.Join(wsRoot, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsRoot, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := BuildBwrapArgs(wsRoot, "", []string{"go", "test", "./..."})
	joined := strings.Join(args, " ")
	wantMask := "--size 4096 --tmpfs /work/.git"
	if !strings.Contains(joined, wantMask) {
		t.Fatalf("expected bwrap args to mask .git with isolated tmpfs (%q), got %v", wantMask, args)
	}
	if !strings.Contains(joined, "--ro-bind /dev/null /work/.env") {
		t.Fatalf("expected bwrap args to mask .env with /dev/null, got %v", args)
	}

	// Repeated ** segments must resolve quickly via collapsed DP without combinatorial blowup.
	start := time.Now()
	evilGlob := strings.Repeat("**/", 20) + "*.nonexistent"
	ok, err := matchGlobPath(evilGlob, "a/b/c/d/e/f/g/h/i/j/k/file.go")
	if err != nil || ok {
		t.Fatalf("matchGlobPath(%q) = (%v, %v), want (false, nil)", evilGlob, ok, err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("matchGlobPath took too long: %v", time.Since(start))
	}
}

func TestEditFileLifecycleDeleteRenameAndAutoDiff(t *testing.T) {
	wsDir := t.TempDir()
	initTestGitRepo(t, wsDir)
	_ = os.MkdirAll(filepath.Join(wsDir, "sub"), 0o755)
	_ = os.Symlink("main.go", filepath.Join(wsDir, "link.go"))
	_ = os.WriteFile(filepath.Join(wsDir, "large.txt"), []byte(strings.Repeat("line for bounded auto_diff truncation check\n", 400)), 0o644)

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{
		ID:     "wt_life",
		Repo:   "demo",
		Branch: "main",
		Root:   wsDir,
		Mode:   workspace.ModeWrite,
		Kind:   workspace.KindSession,
	})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. Create returns bounded auto_diff.
	cRes := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id":   "wt_life",
		"path":           "new.go",
		"create_content": "package demo\n\nfunc Added() int { return 1 }\n",
	}, workspace.ModeExec)
	if cRes.IsError || !strings.Contains(cRes.Text, `"auto_diff"`) || !strings.Contains(cRes.Text, "+func Added()") {
		t.Fatalf("expected create auto_diff, got err=%v text=%s", cRes.IsError, cRes.Text)
	}

	// 2. Patch returns structured auto_diff.
	pRes := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_life",
		"path":         "main.go",
		"edits":        []any{map[string]any{"old_text": "hello", "new_text": "world"}},
	}, workspace.ModeExec)
	var pParsed struct {
		AutoDiff string `json:"auto_diff"`
	}
	if pRes.IsError || json.Unmarshal([]byte(pRes.Text), &pParsed) != nil ||
		!strings.Contains(pParsed.AutoDiff, "-\treturn \"hello\"") || !strings.Contains(pParsed.AutoDiff, "+\treturn \"world\"") {
		t.Fatalf("expected patch auto_diff, got err=%v text=%s", pRes.IsError, pRes.Text)
	}

	// 3. Rename regular file safely, rejecting overwrite & directory.
	rRes := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_life",
		"path":         "new.go",
		"rename_to":    "sub/moved.go",
	}, workspace.ModeExec)
	var rParsed struct {
		RenamedTo string `json:"renamed_to"`
	}
	if rRes.IsError || json.Unmarshal([]byte(rRes.Text), &rParsed) != nil || rParsed.RenamedTo != "sub/moved.go" {
		t.Fatalf("expected rename success, got err=%v text=%s", rRes.IsError, rRes.Text)
	}
	if _, stErr := os.Stat(filepath.Join(wsDir, "new.go")); !os.IsNotExist(stErr) {
		t.Fatalf("expected source file gone after rename")
	}
	if dirRename := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_life",
		"path":         "sub",
		"rename_to":    "sub2",
	}, workspace.ModeExec); !dirRename.IsError {
		t.Fatalf("expected directory rename rejected, got %s", dirRename.Text)
	}

	// 4. Rename & Delete reject symlink, directory, .git, sensitive paths, and existing destination targets.
	for _, badTarget := range []string{"link.go", "sub", ".git/config"} {
		badDel := execSvc.Execute(ctx, "edit_file", map[string]any{
			"workspace_id": "wt_life",
			"path":         badTarget,
			"delete":       true,
		}, workspace.ModeExec)
		if !badDel.IsError {
			t.Fatalf("expected delete of %q rejected, got %s", badTarget, badDel.Text)
		}
	}
	for _, badRenameDst := range []string{".git/config", ".env", "main.go"} {
		badRename := execSvc.Execute(ctx, "edit_file", map[string]any{
			"workspace_id": "wt_life",
			"path":         "sub/moved.go",
			"rename_to":    badRenameDst,
		}, workspace.ModeExec)
		if !badRename.IsError {
			t.Fatalf("expected rename_to=%q rejected, got %s", badRenameDst, badRename.Text)
		}
	}
	delRes := execSvc.Execute(ctx, "edit_file", map[string]any{
		"workspace_id": "wt_life",
		"path":         "large.txt",
		"delete":       true,
	}, workspace.ModeExec)
	if delRes.IsError {
		t.Fatalf("delete large.txt failed: %s", delRes.Text)
	}
	var delParsed struct {
		Deleted           bool   `json:"deleted"`
		AutoDiff          string `json:"auto_diff"`
		AutoDiffTruncated bool   `json:"auto_diff_truncated"`
	}
	if err := json.Unmarshal([]byte(delRes.Text), &delParsed); err != nil {
		t.Fatal(err)
	}
	if !delParsed.Deleted || !delParsed.AutoDiffTruncated || len(delParsed.AutoDiff) > maxEditAutoDiffBytes+64 {
		t.Fatalf("expected deleted=true & bounded auto_diff (<=8KiB), got truncated=%v len=%d", delParsed.AutoDiffTruncated, len(delParsed.AutoDiff))
	}
}

func TestApplyRuntimeLimitsHotReloadsSandboxTmpfsBytes(t *testing.T) {
	reg := workspace.NewRegistry()
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:          reg,
		MaxMode:           workspace.ModeExec,
		SandboxTmpfsBytes: 512 * 1024 * 1024,
	})
	if err != nil {
		t.Fatal(err)
	}

	const tenGiB = int64(10240) * 1024 * 1024
	execSvc.ApplyRuntimeLimits(workspace.ModeExec, 0, 0, tenGiB, 0, nil, nil, nil, nil)
	if got := execSvc.cfgSnapshot().SandboxTmpfsBytes; got != tenGiB {
		t.Fatalf("SandboxTmpfsBytes after hot-reload = %d, want %d", got, tenGiB)
	}

	// Passing -1 preserves the current SandboxTmpfsBytes value.
	execSvc.ApplyRuntimeLimits(workspace.ModeExec, 0, 0, -1, 0, nil, nil, nil, nil)
	if got := execSvc.cfgSnapshot().SandboxTmpfsBytes; got != tenGiB {
		t.Fatalf("SandboxTmpfsBytes after -1 = %d, want %d (unchanged)", got, tenGiB)
	}

	// Passing 0 switches cleanly to auto mode (0 -> 10 GiB default in bwrap).
	execSvc.ApplyRuntimeLimits(workspace.ModeExec, 0, 0, 0, 0, nil, nil, nil, nil)
	if got := execSvc.cfgSnapshot().SandboxTmpfsBytes; got != 0 {
		t.Fatalf("SandboxTmpfsBytes after 0 = %d, want 0 (auto)", got)
	}
}
