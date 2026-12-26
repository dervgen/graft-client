package tools

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestReadFileBatchFilesAndBudget(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "a.go"), []byte("package demo\n\nfunc Alpha() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "b.go"), []byte("package demo\n\nfunc Beta() int { return 2 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("SECRET=123\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_batch_read", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	// Partial error isolation: valid a.go + b.go outline succeed while .env & missing.go report entry-level errors.
	res := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_batch_read",
		"files": []any{
			map[string]any{"path": "a.go"},
			map[string]any{"path": "b.go", "mode": "outline"},
			map[string]any{"path": ".env"},
			map[string]any{"path": "missing.go"},
		},
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("expected partial success in batch read_file, got err: %s", res.Text)
	}
	var parsed struct {
		Mode  string `json:"mode"`
		Count int    `json:"count"`
		Files []struct {
			Path      string          `json:"path"`
			Mode      string          `json:"mode"`
			Content   string          `json:"content"`
			Symbols   []outlineSymbol `json:"symbols"`
			Error     string          `json:"error"`
			ErrorCode string          `json:"error_code"`
		} `json:"files"`
	}
	if err := json.Unmarshal([]byte(res.Text), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Mode != "batch" || parsed.Count != 4 {
		t.Fatalf("unexpected batch header: %+v", parsed)
	}
	if !strings.Contains(parsed.Files[0].Content, "func Alpha()") {
		t.Fatalf("expected a.go content, got %+v", parsed.Files[0])
	}
	if len(parsed.Files[1].Symbols) == 0 {
		t.Fatalf("expected b.go outline symbols, got %+v", parsed.Files[1])
	}
	if parsed.Files[2].ErrorCode != string(toolspec.ErrCodeSensitivePath) {
		t.Fatalf("expected .env E_SENSITIVE_PATH, got %+v", parsed.Files[2])
	}
	if parsed.Files[3].Error == "" {
		t.Fatalf("expected missing.go error, got %+v", parsed.Files[3])
	}

	// Reject mode="image" inside batch files.
	imgBatch := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_batch_read",
		"files":        []any{map[string]any{"path": "a.go", "mode": "image"}},
	}, workspace.ModeRead)
	if !imgBatch.IsError || imgBatch.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected image mode in batch to fail, got err=%v code=%s", imgBatch.IsError, imgBatch.Telemetry.ErrorCode)
	}
}

func TestReadFileImageMode(t *testing.T) {
	wsDir := t.TempDir()
	img := image.NewRGBA(image.Rect(0, 0, 4, 3))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "shot.png"), pngBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "vec.svg"), []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "secret_img.png"), pngBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_img", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	res := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_img",
		"path":         "shot.png",
		"mode":         "image",
	}, workspace.ModeRead)
	if res.IsError || len(res.Images) != 1 {
		t.Fatalf("expected 1 image content block, got err=%v imgs=%d text=%s", res.IsError, len(res.Images), res.Text)
	}
	if res.Images[0].MIMEType != "image/png" {
		t.Fatalf("mime = %q, want image/png", res.Images[0].MIMEType)
	}
	decoded, err := base64.StdEncoding.DecodeString(res.Images[0].Data)
	if err != nil || !bytes.Equal(decoded, pngBuf.Bytes()) {
		t.Fatalf("base64 image payload mismatch (err=%v)", err)
	}
	if !strings.Contains(res.Text, `"width": 4`) || !strings.Contains(res.Text, `"height": 3`) {
		t.Fatalf("expected width/height metadata, got %s", res.Text)
	}

	// Reject SVG and sensitive paths.
	svgRes := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_img",
		"path":         "vec.svg",
		"mode":         "image",
	}, workspace.ModeRead)
	if !svgRes.IsError || svgRes.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected SVG rejection, got err=%v code=%s", svgRes.IsError, svgRes.Telemetry.ErrorCode)
	}
	secRes := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_img",
		"path":         "secret_img.png",
		"mode":         "image",
	}, workspace.ModeRead)
	if !secRes.IsError || secRes.Telemetry.ErrorCode != toolspec.ErrCodeSensitivePath {
		t.Fatalf("expected sensitive path rejection, got err=%v code=%s", secRes.IsError, secRes.Telemetry.ErrorCode)
	}
}

func TestEditFileBatchTransactionalAndRollback(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "one.txt"), []byte("alpha\nbeta\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "old.txt"), []byte("move me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "drop.txt"), []byte("remove me\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{
		ID:        "ws_batch_edit",
		Repo:      "demo",
		Branch:    "main",
		Root:      wsDir,
		Mode:      workspace.ModeWrite,
		Kind:      workspace.KindSession,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry:       reg,
		MaxMode:        workspace.ModeExec,
		ConsoleBaseURL: "https://graft.example.com/gemini-dev/console",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Atomic failure: second op fails -> first file one.txt MUST remain untouched!
	failRes := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id": "ws_batch_edit",
		"batch_edits": []any{
			map[string]any{
				"path":  "one.txt",
				"edits": []any{map[string]any{"old_text": "alpha", "new_text": "ALPHA"}},
			},
			map[string]any{
				"path":  "old.txt",
				"edits": []any{map[string]any{"old_text": "NOT_PRESENT", "new_text": "X"}},
			},
		},
	}, workspace.ModeWrite)
	if !failRes.IsError || failRes.Telemetry.ErrorCode != toolspec.ErrCodeEditNoMatch {
		t.Fatalf("expected atomic failure E_EDIT_NO_MATCH, got err=%v code=%s", failRes.IsError, failRes.Telemetry.ErrorCode)
	}
	rawOne, _ := os.ReadFile(filepath.Join(wsDir, "one.txt"))
	if string(rawOne) != "alpha\nbeta\n" {
		t.Fatalf("one.txt was mutated despite Phase-1 failure: %q", string(rawOne))
	}

	// 2. Full batch success: patch + create + rename + delete + console_url.
	okRes := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id": "ws_batch_edit",
		"batch_edits": []any{
			map[string]any{
				"path":  "one.txt",
				"edits": []any{map[string]any{"old_text": "alpha", "new_text": "ALPHA"}},
			},
			map[string]any{
				"path":           "new.txt",
				"create_content": "brand new\n",
			},
			map[string]any{
				"path":      "old.txt",
				"rename_to": "moved.txt",
			},
			map[string]any{
				"path":   "drop.txt",
				"delete": true,
			},
		},
	}, workspace.ModeWrite)
	if okRes.IsError {
		t.Fatalf("batch_edits failed: %s", okRes.Text)
	}
	if !strings.Contains(okRes.Text, `"files_applied": 4`) || !strings.Contains(okRes.Text, `"console_url"`) || !strings.Contains(okRes.Text, `ws=ws_batch_edit\u0026tab=diff`) && !strings.Contains(okRes.Text, `ws=ws_batch_edit&tab=diff`) {
		t.Fatalf("unexpected batch_edits payload: %s", okRes.Text)
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "one.txt")); string(raw) != "ALPHA\nbeta\n" {
		t.Fatalf("one.txt not patched: %q", string(raw))
	}
	if raw, _ := os.ReadFile(filepath.Join(wsDir, "moved.txt")); string(raw) != "move me\n" {
		t.Fatalf("moved.txt not renamed: %q", string(raw))
	}
	if _, err := os.Stat(filepath.Join(wsDir, "drop.txt")); !os.IsNotExist(err) {
		t.Fatalf("drop.txt was not deleted")
	}
}

func TestEditFileLintHintsGoAndJSON(t *testing.T) {
	wsDir := t.TempDir()
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{
		ID:        "ws_lint",
		Repo:      "demo",
		Branch:    "main",
		Root:      wsDir,
		Mode:      workspace.ModeWrite,
		Kind:      workspace.KindSession,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeWrite})
	if err != nil {
		t.Fatal(err)
	}

	// Unformatted Go triggers non-blocking gofmt hint without mutating file.
	unfmtGo := "package demo\nfunc   BadFmt( )  int{return 1}\n"
	resFmt := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id":   "ws_lint",
		"path":           "fmt.go",
		"create_content": unfmtGo,
	}, workspace.ModeWrite)
	if resFmt.IsError || !strings.Contains(resFmt.Text, `"gofmt"`) {
		t.Fatalf("expected gofmt lint_hint, got err=%v text=%s", resFmt.IsError, resFmt.Text)
	}
	diskGo, _ := os.ReadFile(filepath.Join(wsDir, "fmt.go"))
	if string(diskGo) != unfmtGo {
		t.Fatalf("lint_hints must not silently rewrite file")
	}

	// Broken Go syntax reports go/parser error line.
	resGoErr := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id":   "ws_lint",
		"path":           "broken.go",
		"create_content": "package demo\nfunc Broken( {\n",
	}, workspace.ModeWrite)
	if resGoErr.IsError || !strings.Contains(resGoErr.Text, `"go/parser"`) {
		t.Fatalf("expected go/parser lint_hint, got err=%v text=%s", resGoErr.IsError, resGoErr.Text)
	}

	// Invalid JSON reports json syntax error.
	resJSONErr := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id":   "ws_lint",
		"path":           "bad.json",
		"create_content": "{\n  \"a\": \n}\n",
	}, workspace.ModeWrite)
	if resJSONErr.IsError || !strings.Contains(resJSONErr.Text, `"tool": "json"`) {
		t.Fatalf("expected json lint_hint, got err=%v text=%s", resJSONErr.IsError, resJSONErr.Text)
	}

	// Valid formatted Go omits lint_hints completely.
	resOK := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id":   "ws_lint",
		"path":           "clean.go",
		"create_content": "package demo\n\nfunc Clean() int { return 1 }\n",
	}, workspace.ModeWrite)
	if resOK.IsError || strings.Contains(resOK.Text, `"lint_hints"`) {
		t.Fatalf("expected no lint_hints on clean Go, got %s", resOK.Text)
	}
}

func TestWorkspaceNotesCRUDAndEvictionCleanup(t *testing.T) {
	dataDir := t.TempDir()
	notesDir := filepath.Join(dataDir, "state", "notes")
	notesStore, err := workspace.NewNotesStore(notesDir)
	if err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	reg.RegisterEvictHook(notesStore.Delete)

	wsDir := t.TempDir()
	baseDir := t.TempDir()
	_ = reg.Register(workspace.Workspace{ID: "wt_base", Repo: "demo", Branch: "main", Root: baseDir, Mode: workspace.ModeExec, Kind: workspace.KindBaseline, Immutable: true})
	_ = reg.Register(workspace.Workspace{ID: "ws_notes", Repo: "demo", Branch: "feat/x", Root: wsDir, Mode: workspace.ModeWrite, Kind: workspace.KindSession})

	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, Notes: notesStore, MaxMode: workspace.ModeExec})
	if err != nil {
		t.Fatal(err)
	}

	// Immutable baseline rejects set.
	immRes := execSvc.Execute(context.Background(), "workspace_notes", map[string]any{
		"workspace_id": "wt_base",
		"action":       "set",
		"goal":         "should fail",
	}, workspace.ModeWrite)
	if !immRes.IsError || immRes.Telemetry.ErrorCode != toolspec.ErrCodeBaselineImmutable {
		t.Fatalf("expected E_BASELINE_IMMUTABLE, got err=%v code=%s", immRes.IsError, immRes.Telemetry.ErrorCode)
	}

	// Set notes on writable session workspace.
	setRes := execSvc.Execute(context.Background(), "workspace_notes", map[string]any{
		"workspace_id": "ws_notes",
		"action":       "set",
		"goal":         "Implement PLAN-0007",
		"plan":         "1. Add notes\n2. Verify",
		"checklist": []any{
			map[string]any{"title": "Add notes", "status": "done"},
			map[string]any{"title": "Verify", "status": "in_progress"},
		},
		"append_finding": "os.OpenRoot already blocks symlinks",
	}, workspace.ModeWrite)
	if setRes.IsError || !strings.Contains(setRes.Text, `"saved": true`) {
		t.Fatalf("workspace_notes set failed: %s", setRes.Text)
	}

	// Ensure nothing was written inside git working dir wsDir.
	entries, _ := os.ReadDir(wsDir)
	if len(entries) != 0 {
		t.Fatalf("workspace_notes leaked files into wsDir: %v", entries)
	}

	// workspace_context automatically surfaces persisted notes.
	ctxRes := execSvc.Execute(context.Background(), "workspace_context", map[string]any{
		"workspace_id": "ws_notes",
	}, workspace.ModeRead)
	if ctxRes.IsError || !strings.Contains(ctxRes.Text, "Implement PLAN-0007") || !strings.Contains(ctxRes.Text, "os.OpenRoot already blocks symlinks") {
		t.Fatalf("workspace_context did not surface notes: %s", ctxRes.Text)
	}

	// Deleting workspace from registry triggers evict hook and removes note file.
	if err := reg.Delete("ws_notes"); err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(filepath.Join(notesDir, "ws_notes.json")); !os.IsNotExist(statErr) {
		t.Fatalf("expected notes file to be deleted on workspace eviction")
	}
}

func TestScopedRuleHintsGlobAndDedup(t *testing.T) {
	wsDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(wsDir, ".agents", "rules"), 0o755)
	_ = os.MkdirAll(filepath.Join(wsDir, "web", "src"), 0o755)
	_ = os.WriteFile(filepath.Join(wsDir, "web", "AGENTS.md"), []byte("# Web Guidelines\nUse Tecton tokens.\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, ".agents", "rules", "10-ts.md"), []byte("---\ntrigger: glob\nglobs:\n  - \"web/**/*.ts\"\n  - \"web/**/*.tsx\"\n---\n# TypeScript Rule\nNo inline styles.\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, ".agents", "rules", "20-py.md"), []byte("---\ntrigger: glob\nglob: \"**/*.py\"\n---\n# Python Rule\nUse ruff.\n"), 0o644)

	delivered := map[string]bool{}
	hints, newly := CollectScopedRuleHints(wsDir, []string{"web/src/App.tsx"}, delivered)
	if len(hints) != 2 || len(newly) != 2 {
		t.Fatalf("expected 2 matching rule hints (web/AGENTS.md + 10-ts.md), got %+v", hints)
	}
	for _, p := range newly {
		delivered[p] = true
	}
	// Repeating same path yields 0 new hints.
	hints2, newly2 := CollectScopedRuleHints(wsDir, []string{"web/src/Other.tsx"}, delivered)
	if len(hints2) != 0 || len(newly2) != 0 {
		t.Fatalf("expected deduplication, got %+v", hints2)
	}
}

func TestExtractFailureSummaryMultiToolchain(t *testing.T) {
	log := strings.Join([]string{
		"=== RUN   TestAlpha",
		"--- FAIL: TestAlpha (0.01s)",
		"    alpha_test.go:12: boom",
		"internal/tools/foo.go:45:10: undefined: missingSym",
		"FAIL\tgithub.com/dervgen/graft-client/internal/tools\t[build failed]",
		"FAILED tests/test_math.py::test_grad",
		"E   AssertionError: expected 1 == 2",
		"web/src/App.tsx(18,5): error TS2322: Type 'string' is not assignable to type 'number'.",
		"error[E0308]: mismatched types",
		"ERROR: //pkg:target: Build did NOT complete successfully",
	}, "\n")

	sum := ExtractFailureSummary(log, []string{"go", "test", "./..."})
	if sum == nil {
		t.Fatal("expected non-nil FailureSummary")
	}
	if len(sum.FailedTests) < 2 || len(sum.Diagnostics) < 4 {
		t.Fatalf("expected multiple failed tests & diagnostics, got %+v", sum)
	}
}

func TestWorkspaceContextRepoMap(t *testing.T) {
	wsDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(wsDir, "cmd", "app"), 0o755)
	_ = os.MkdirAll(filepath.Join(wsDir, "node_modules", "pkg"), 0o755)
	_ = os.WriteFile(filepath.Join(wsDir, "go.mod"), []byte("module example.com/demo\n\ngo 1.27\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "cmd", "app", "main.go"), []byte("package main\n\nfunc RunServer() {}\n\nfunc main() { RunServer() }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, ".env"), []byte("SECRET=x\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "node_modules", "pkg", "index.js"), []byte("function ignored() {}\n"), 0o644)

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_map", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	res := execSvc.Execute(context.Background(), "workspace_context", map[string]any{
		"workspace_id": "wt_map",
		"include":      []any{"repo_map"},
	}, workspace.ModeRead)
	if res.IsError {
		t.Fatalf("workspace_context repo_map failed: %s", res.Text)
	}
	if !strings.Contains(res.Text, "RunServer") || !strings.Contains(res.Text, "cmd/app/main.go") {
		t.Fatalf("expected repo_map symbols & entrypoints, got %s", res.Text)
	}
	if strings.Contains(res.Text, ".env") || strings.Contains(res.Text, "node_modules") {
		t.Fatalf("repo_map leaked ignored or sensitive files: %s", res.Text)
	}
}

func TestReadFileHardeningValidationAndOutlineBudget(t *testing.T) {
	wsDir := t.TempDir()
	// Corrupted PNG (magic header only).
	_ = os.WriteFile(filepath.Join(wsDir, "bad.png"), []byte("\x89PNG\r\n\x1a\nnot-a-valid-ihdr"), 0o644)
	// Valid RIFF/WEBP VP8 header + invalid WebP.
	_ = os.WriteFile(filepath.Join(wsDir, "ok.webp"), []byte("RIFF\x18\x00\x00\x00WEBPVP8 \x0c\x00\x00\x00xxxxxxxxxxxx"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "bad.webp"), []byte("RIFF\x18\x00\x00\x00WEBPJUNK\x04\x00\x00\x00abcd"), 0o644)

	// Generate a large Go file with 150 functions so multiple batch outlines exhaust hardReadMaxBytes (48 KiB).
	var bigGo strings.Builder
	bigGo.WriteString("package big\n\n")
	for i := 0; i < 150; i++ {
		bigGo.WriteString("func ExportedFunctionWithLongSignatureName" + strconv.Itoa(i) + "(alpha, beta, gamma string) (string, error) { return alpha, nil }\n")
	}
	for i := 0; i < 6; i++ {
		_ = os.WriteFile(filepath.Join(wsDir, "big"+strconv.Itoa(i)+".go"), []byte(bigGo.String()), 0o644)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_read_hard", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}

	// Conflicting top-level params with files[].
	conf := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_read_hard",
		"mode":         "outline",
		"files":        []any{map[string]any{"path": "big0.go"}},
	}, workspace.ModeRead)
	if !conf.IsError || conf.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected invalid params when combining files with top-level mode, got %+v", conf)
	}

	// Corrupted PNG & invalid WebP rejected; valid WebP accepted.
	badPNG := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_read_hard",
		"path":         "bad.png",
		"mode":         "image",
	}, workspace.ModeRead)
	if !badPNG.IsError {
		t.Fatalf("expected corrupted PNG to fail, got %s", badPNG.Text)
	}
	badWebP := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_read_hard",
		"path":         "bad.webp",
		"mode":         "image",
	}, workspace.ModeRead)
	if !badWebP.IsError {
		t.Fatalf("expected invalid WebP chunk to fail, got %s", badWebP.Text)
	}
	okWebP := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_read_hard",
		"path":         "ok.webp",
		"mode":         "image",
	}, workspace.ModeRead)
	if okWebP.IsError || len(okWebP.Images) != 1 || okWebP.Images[0].MIMEType != "image/webp" {
		t.Fatalf("expected valid WebP image response, got err=%v images=%+v text=%s", okWebP.IsError, okWebP.Images, okWebP.Text)
	}

	// Batch outlines respect total 48 KiB budget and mark truncated=true.
	batchRes := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_read_hard",
		"files": []any{
			map[string]any{"path": "big0.go", "mode": "outline"},
			map[string]any{"path": "big1.go", "mode": "outline"},
			map[string]any{"path": "big2.go", "mode": "outline"},
			map[string]any{"path": "big3.go", "mode": "outline"},
			map[string]any{"path": "big4.go", "mode": "outline"},
			map[string]any{"path": "big5.go", "mode": "outline"},
		},
	}, workspace.ModeRead)
	if batchRes.IsError || !batchRes.Telemetry.Truncated || len(batchRes.Text) > 56*1024 {
		t.Fatalf("expected bounded truncated batch outline result, err=%v trunc=%v len=%d", batchRes.IsError, batchRes.Telemetry.Truncated, len(batchRes.Text))
	}
}

func TestEditFileBatchSymlinkAndDiffTruncatedHardening(t *testing.T) {
	wsDir := t.TempDir()
	outsideDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("outside\n"), 0o644)
	_ = os.Symlink(outsideDir, filepath.Join(wsDir, "symdir"))
	_ = os.WriteFile(filepath.Join(wsDir, "keep.txt"), []byte("hello\n"), 0o644)

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_batch_sym", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeWrite, Kind: workspace.KindSession})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeWrite})
	if err != nil {
		t.Fatal(err)
	}

	// Rename into symlink directory must be rejected.
	symRename := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id": "wt_batch_sym",
		"batch_edits": []any{
			map[string]any{"path": "keep.txt", "rename_to": "symdir/escaped.txt"},
		},
	}, workspace.ModeWrite)
	if !symRename.IsError {
		t.Fatalf("expected symlink rename target rejection, got %s", symRename.Text)
	}

	// Large single-file create inside batch_edits must propagate auto_diff_truncated=true.
	var bigContent strings.Builder
	for i := 0; i < 600; i++ {
		bigContent.WriteString("line number with plenty of text padding to exceed 16KiB diff budget\n")
	}
	bigRes := execSvc.Execute(context.Background(), "edit_file", map[string]any{
		"workspace_id": "wt_batch_sym",
		"batch_edits": []any{
			map[string]any{"path": "big_created.txt", "create_content": bigContent.String()},
		},
	}, workspace.ModeWrite)
	if bigRes.IsError || !strings.Contains(bigRes.Text, `"auto_diff_truncated": true`) || !bigRes.Telemetry.Truncated {
		t.Fatalf("expected auto_diff_truncated propagation in batch create, err=%v trunc=%v text=%s", bigRes.IsError, bigRes.Telemetry.Truncated, bigRes.Text)
	}
}

func TestParseRuffConciseAndExtractFailureSummaryHardening(t *testing.T) {
	// Ruff multi-file concise parsing + skipping Found / [*] / warning lines.
	if _, ok := parseRuffConciseLine("Found 2 errors.", "a.py"); ok {
		t.Fatal("expected Found summary line to be skipped")
	}
	if _, ok := parseRuffConciseLine("[*] 1 fixable with the --fix option.", "a.py"); ok {
		t.Fatal("expected [*] line to be skipped")
	}
	h, ok := parseRuffConciseLine("/work/pkg/sub/b.py:14:9: F401 `os` imported but unused", "a.py")
	if !ok || h.Path != "pkg/sub/b.py" || h.Line != 14 || h.Column != 9 || h.Tool != "ruff" {
		t.Fatalf("unexpected parsed ruff hint: ok=%v hint=%+v", ok, h)
	}

	// ANSI stripping + Rust test + Go _test.go assertion + Vitest non-duplication.
	log := strings.Join([]string{
		"\x1b[31m--- FAIL: TestBeta (0.02s)\x1b[0m",
		"    beta_test.go:44: expected 200 got 500",
		"test parser::tests::handles_escape ... FAILED",
		"\x1b[31mFAIL\x1b[39m src/pages/WorkspacesPage.test.tsx > WorkspacesPage > opens drawer",
		"FAIL\tgithub.com/dervgen/graft-client/internal/tools\t0.123s",
		"src/app.py:10:5: E999 SyntaxError",
	}, "\n")
	sum := ExtractFailureSummary(log, nil)
	if sum == nil {
		t.Fatal("expected FailureSummary")
	}
	joinedTests := strings.Join(sum.FailedTests, "\n")
	joinedDiags := strings.Join(sum.Diagnostics, "\n")
	if !strings.Contains(joinedTests, "TestBeta") || !strings.Contains(joinedTests, "parser::tests::handles_escape") || !strings.Contains(joinedTests, "src/pages/WorkspacesPage.test.tsx") {
		t.Fatalf("missing expected failed tests: %+v", sum.FailedTests)
	}
	if strings.Contains(joinedTests, "github.com/dervgen/graft-client/internal/tools\t0.123s") {
		t.Fatalf("Go FAIL summary line should not match vitest pattern: %+v", sum.FailedTests)
	}
	if !strings.Contains(joinedDiags, "beta_test.go:44:") || !strings.Contains(joinedDiags, "src/app.py:10:5:") {
		t.Fatalf("missing expected Go test / lint diagnostics: %+v", sum.Diagnostics)
	}
}

func TestNotesErrorClassificationAndNestedRuleRelativeGlob(t *testing.T) {
	wsDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(wsDir, "services", "api", ".agents", "rules"), 0o755)
	_ = os.MkdirAll(filepath.Join(wsDir, "services", "api", "handlers"), 0o755)
	_ = os.WriteFile(
		filepath.Join(wsDir, "services", "api", ".agents", "rules", "handlers.md"),
		[]byte("---\ntrigger: glob\nglob: \"handlers/*.go\"\n---\nValidate all inputs in handlers.\n"),
		0o644,
	)
	hints, newly := CollectScopedRuleHints(wsDir, []string{"services/api/handlers/auth.go"}, map[string]bool{})
	if len(hints) != 1 || len(newly) != 1 || hints[0].Path != "services/api/.agents/rules/handlers.md" {
		t.Fatalf("expected nested relative glob rule match, got hints=%+v newly=%v", hints, newly)
	}

	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_notes_err", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeWrite, Kind: workspace.KindSession})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeWrite})
	if err != nil {
		t.Fatal(err)
	}
	wsRes := execSvc.Execute(context.Background(), "workspace_notes", map[string]any{
		"workspace_id":   "wt_notes_err",
		"action":         "set",
		"append_finding": "   ",
	}, workspace.ModeWrite)
	if !wsRes.IsError || wsRes.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected invalid params for whitespace append_finding, got %+v", wsRes)
	}
}

func TestReadLinesWindowTinyBudgetAndRangesStarvationHardening(t *testing.T) {
	wsDir := t.TempDir()
	longLine := strings.Repeat("a", 120) + "\nsecond line\n"
	if err := os.WriteFile(filepath.Join(wsDir, "long.txt"), []byte(longLine), 0o644); err != nil {
		t.Fatal(err)
	}
	var many strings.Builder
	for i := 1; i <= 520; i++ {
		_, _ = many.WriteString("line ")
		_, _ = many.WriteString(strconv.Itoa(i))
		_ = many.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(wsDir, "many.txt"), []byte(many.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Zero-budget readLinesWindow reports HasMore and NextStartLine cleanly.
	zeroRes, code, err := readLinesWindow(wsDir, "long.txt", 3, 5, true, 0, 100)
	if err != nil || code != toolspec.ErrCodeOK || !zeroRes.Truncated || !zeroRes.HasMore || zeroRes.NextStartLine != 3 {
		t.Fatalf("unexpected zero-budget readLinesWindow result: code=%s err=%v res=%+v", code, err, zeroRes)
	}

	// 2. Tiny positive byteBudget where prefix "1: " exceeds byteBudget must NOT leak full un-truncated line.
	tinyRes, code, err := readLinesWindow(wsDir, "long.txt", 1, 10, true, 10, 2)
	if err != nil || code != toolspec.ErrCodeOK || !tinyRes.Truncated || tinyRes.LinesRead != 1 || tinyRes.Content != "1: " {
		t.Fatalf("expected prefix-only bounded truncation on tiny byteBudget, code=%s err=%v res=%+v", code, err, tinyRes)
	}

	// 3. Byte-exact budget fits full first line "1: abc" (6 bytes) identically to trimReadLinesResult.
	if err := os.WriteFile(filepath.Join(wsDir, "exact.txt"), []byte("abc\ndef\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	exactRes, code, err := readLinesWindow(wsDir, "exact.txt", 1, 10, true, 10, 6)
	if err != nil || code != toolspec.ErrCodeOK || exactRes.Content != "1: abc" || !exactRes.HasMore || exactRes.NextStartLine != 2 {
		t.Fatalf("expected byte-exact 6-byte first line fit, code=%s err=%v res=%+v", code, err, exactRes)
	}

	// 4. execReadRanges when an earlier range consumes the 48 KiB budget on line 1:
	//    the starved second range [1..3] (with lines_returned=0 and StartLine=1) must report has_more=true.
	bigLine1 := strings.Repeat("z", hardReadMaxBytes+1024) + "\nsecond\nthird\n"
	if err := os.WriteFile(filepath.Join(wsDir, "bigline1.txt"), []byte(bigLine1), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	_ = reg.Register(workspace.Workspace{ID: "wt_ranges_starved", Repo: "demo", Branch: "main", Root: wsDir, Mode: workspace.ModeRead})
	execSvc, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeRead})
	if err != nil {
		t.Fatal(err)
	}
	rangesRes := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_ranges_starved",
		"path":         "bigline1.txt",
		"ranges": []any{
			map[string]any{"start_line": 1, "end_line": 3},
			map[string]any{"start_line": 1, "end_line": 3},
		},
	}, workspace.ModeRead)
	if rangesRes.IsError {
		t.Fatalf("execReadRanges unexpected error: %s", rangesRes.Text)
	}
	var doc struct {
		Truncated bool `json:"truncated"`
		Segments  []struct {
			StartLine     int  `json:"start_line"`
			EndLine       int  `json:"end_line"`
			LinesReturned int  `json:"lines_returned"`
			Truncated     bool `json:"truncated"`
			HasMore       bool `json:"has_more"`
		} `json:"segments"`
	}
	if err := json.Unmarshal([]byte(rangesRes.Text), &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.Truncated || len(doc.Segments) != 2 {
		t.Fatalf("expected truncated 2-segment output, got %+v", doc)
	}
	starved := doc.Segments[1]
	if starved.LinesReturned != 0 || starved.EndLine != 0 || !starved.Truncated || !starved.HasMore {
		t.Fatalf("expected starved [1..3] segment at StartLine=1 to mark truncated=true and has_more=true, got %+v", starved)
	}

	manyRes := execSvc.Execute(context.Background(), "read_file", map[string]any{
		"workspace_id": "wt_ranges_starved",
		"path":         "many.txt",
		"ranges": []any{
			map[string]any{"start_line": 1, "end_line": 500},
			map[string]any{"start_line": 501, "end_line": 520},
		},
	}, workspace.ModeRead)
	if manyRes.IsError {
		t.Fatalf("execReadRanges many.txt unexpected error: %s", manyRes.Text)
	}
	var manyDoc struct {
		Truncated bool `json:"truncated"`
		Segments  []struct {
			EndLine       int  `json:"end_line"`
			LinesReturned int  `json:"lines_returned"`
			Truncated     bool `json:"truncated"`
			HasMore       bool `json:"has_more"`
		} `json:"segments"`
	}
	if err := json.Unmarshal([]byte(manyRes.Text), &manyDoc); err != nil {
		t.Fatal(err)
	}
	if !manyDoc.Truncated || len(manyDoc.Segments) != 2 || manyDoc.Segments[1].LinesReturned != 0 || !manyDoc.Segments[1].HasMore {
		t.Fatalf("expected 500-line starved segment [501..520] to report lines_returned=0 & has_more=true, got %+v", manyDoc)
	}
}
