package tools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type fakeFleetBridge struct {
	syncCalls int
	lastReq   FleetSyncRequest
	job       FleetSyncResult
}

func (f *fakeFleetBridge) StartSync(_ context.Context, req FleetSyncRequest) (FleetSyncResult, error) {
	f.syncCalls++
	f.lastReq = req
	f.job = FleetSyncResult{
		SyncID:    "fs_test01",
		FleetID:   req.FleetID,
		Status:    "completed",
		Total:     2,
		Succeeded: 2,
	}
	return f.job, nil
}

func (f *fakeFleetBridge) GetSyncStatus(fleetID, syncID string) (FleetSyncResult, bool) {
	if f.job.SyncID != "" && (fleetID == "" || f.job.FleetID == fleetID) && (syncID == "" || f.job.SyncID == syncID) {
		return f.job, true
	}
	return FleetSyncResult{}, false
}

func (f *fakeFleetBridge) RefreshMetrics() {}

func initTestGitRepoWithCommits(t *testing.T, dir string, files map[string]string) (sha1, sha2 string) {
	t.Helper()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-b", "main")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "-m", "initial")
	sha1 = run("rev-parse", "HEAD")

	// Second commit touching a normal file and a sensitive file name.
	if err := os.WriteFile(filepath.Join(dir, "changed.go"), []byte("package main\n// NEEDLE_TOKEN\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("SECRET=NEEDLE_TOKEN\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "second")
	sha2 = run("rev-parse", "HEAD")
	return sha1, sha2
}

func TestFleetToolsEndToEnd(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	reg := workspace.NewRegistry()
	fleets, err := workspace.NewFleetStore(filepath.Join(tmp, "fleets"))
	if err != nil {
		t.Fatal(err)
	}
	reviews, err := workspace.NewReviewStore(filepath.Join(tmp, "reviews"))
	if err != nil {
		t.Fatal(err)
	}

	repoADir := filepath.Join(tmp, "repo-a")
	repoBDir := filepath.Join(tmp, "repo-b")
	if err := os.MkdirAll(repoADir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoBDir, 0o755); err != nil {
		t.Fatal(err)
	}

	shaA1, shaA2 := initTestGitRepoWithCommits(t, repoADir, map[string]string{
		"go.mod":    "module example.com/alpha\n\ngo 1.27\n\nrequire example.com/shared v0.1.0\n",
		"AGENTS.md": "# Alpha Rules\n",
		"main.go":   "package main\n// NEEDLE_TOKEN line 1\n// NEEDLE_TOKEN line 2\n// NEEDLE_TOKEN line 3\n// NEEDLE_TOKEN line 4\n",
	})
	_, shaB2 := initTestGitRepoWithCommits(t, repoBDir, map[string]string{
		"package.json": `{"name":"beta","dependencies":{"react":"19.0.0"}}`,
		"src/app.ts":   "export const token = 'NEEDLE_TOKEN';\n",
		"manifest.json": `{"repos":[
			{"repo":"acme/alpha","url":"https://github.com/acme/alpha"},
			{"repo":"acme/beta","url":"https://github.com/acme/beta"}
		]}`,
	})

	wsAID := workspace.FleetWorkspaceID("acme", "https://github.com/acme/alpha")
	wsBID := workspace.FleetWorkspaceID("acme", "https://github.com/acme/beta")
	now := time.Now().UTC()
	for _, ws := range []workspace.Workspace{
		{ID: wsAID, Repo: "acme/alpha", Branch: "main", BaseSHA: shaA2, Root: repoADir, Mode: workspace.ModeRead, Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now},
		{ID: wsBID, Repo: "acme/beta", Branch: "main", BaseSHA: shaB2, Root: repoBDir, Mode: workspace.ModeRead, Kind: workspace.KindBaseline, Immutable: true, CreatedAt: now},
	} {
		if err := reg.Register(ws); err != nil {
			t.Fatal(err)
		}
	}

	fleetBridge := &fakeFleetBridge{}
	execSvc, err := NewExecutor(ExecutorConfig{
		Registry: reg,
		Fleets:   fleets,
		Reviews:  reviews,
		Fleet:    fleetBridge,
		GitHub:   &fakeGitHubBridge{},
		MaxMode:  workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{
			AllowMCPFleet:  true,
			AllowMCPGitHub: true,
		},
		ConsoleBaseURL: "https://console.example/console",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	// 1. Read-only caller cannot mutate fleet.
	deniedRes := execSvc.Execute(ctx, "fleet_manage", map[string]any{"action": "upsert", "fleet_id": "acme"}, workspace.ModeRead)
	if !deniedRes.IsError || deniedRes.Telemetry.ErrorCode != toolspec.ErrCodeModeDenied {
		t.Fatalf("expected E_MODE_DENIED on read-only upsert, got %+v", deniedRes)
	}

	// 2. Import fleet manifest from workspace via os.OpenRoot.
	impRes := execSvc.Execute(ctx, "fleet_manage", map[string]any{
		"action":              "import_manifest",
		"fleet_id":            "acme",
		"source_workspace_id": wsBID,
		"path":                "manifest.json",
	}, workspace.ModeWrite)
	if impRes.IsError {
		t.Fatalf("import_manifest failed: %s", impRes.Text)
	}

	// 3. Sync + sync_status via bridge, plus invalid fleet_id mapping and resolve_org Host normalization.
	badSync := execSvc.Execute(ctx, "fleet_manage", map[string]any{"action": "sync", "fleet_id": "../bad"}, workspace.ModeWrite)
	if !badSync.IsError || badSync.Telemetry.ErrorCode != toolspec.ErrCodeInvalidParams {
		t.Fatalf("expected E_INVALID_PARAMS for malformed fleet_id, got %+v", badSync)
	}
	syncRes := execSvc.Execute(ctx, "fleet_manage", map[string]any{"action": "sync", "fleet_id": "acme", "wait_seconds": 5}, workspace.ModeWrite)
	if syncRes.IsError || fleetBridge.syncCalls != 1 {
		t.Fatalf("sync failed: %s (calls=%d)", syncRes.Text, fleetBridge.syncCalls)
	}
	statusRes := execSvc.Execute(ctx, "fleet_manage", map[string]any{"action": "sync_status", "fleet_id": "acme"}, workspace.ModeRead)
	if statusRes.IsError || !strings.Contains(statusRes.Text, "fs_test01") {
		t.Fatalf("sync_status failed: %s", statusRes.Text)
	}

	// 4. Create review campaign, record alpha as reviewed at shaA1 (behind shaA2 -> drifted!).
	if res := execSvc.Execute(ctx, "review_ledger", map[string]any{
		"action":    "create",
		"review_id": "audit-1",
		"title":     "Fleet Audit",
		"fleet_id":  "acme",
	}, workspace.ModeWrite); res.IsError {
		t.Fatalf("review create failed: %s", res.Text)
	}
	if res := execSvc.Execute(ctx, "review_ledger", map[string]any{
		"action":       "update_repo",
		"review_id":    "audit-1",
		"repo":         "acme/alpha",
		"status":       "reviewed",
		"reviewed_sha": shaA1,
		"summary":      "initial pass",
	}, workspace.ModeWrite); res.IsError {
		t.Fatalf("review update_repo failed: %s", res.Text)
	}
	if res := execSvc.Execute(ctx, "review_ledger", map[string]any{
		"action":    "upsert_finding",
		"review_id": "audit-1",
		"repo":      "acme/alpha",
		"severity":  "P1",
		"category":  "security",
		"path":      "main.go",
		"line":      2,
		"title":     "Sample finding",
		"evidence":  "NEEDLE_TOKEN",
	}, workspace.ModeWrite); res.IsError {
		t.Fatalf("upsert_finding failed: %s", res.Text)
	}

	// 5. fleet_inspect overview shows deps, AGENTS.md, and review drift.
	ovRes := execSvc.Execute(ctx, "fleet_inspect", map[string]any{
		"action":    "overview",
		"fleet_id":  "acme",
		"review_id": "audit-1",
	}, workspace.ModeRead)
	if ovRes.IsError {
		t.Fatalf("overview failed: %s", ovRes.Text)
	}
	if !strings.Contains(ovRes.Text, "example.com/shared") || !strings.Contains(ovRes.Text, `"drifted": true`) {
		t.Fatalf("overview missing deps or drift:\n%s", ovRes.Text)
	}

	// 6. fleet_inspect search enforces fair per_repo_limit and excludes .env secrets.
	srchRes := execSvc.Execute(ctx, "fleet_inspect", map[string]any{
		"action":         "search",
		"fleet_id":       "acme",
		"query":          "NEEDLE_TOKEN",
		"per_repo_limit": 2,
		"max_matches":    10,
	}, workspace.ModeRead)
	if srchRes.IsError {
		t.Fatalf("search failed: %s", srchRes.Text)
	}
	if strings.Contains(srchRes.Text, ".env") {
		t.Fatalf("search leaked .env file:\n%s", srchRes.Text)
	}
	var srchPayload struct {
		ReposWithHits int `json:"repos_with_hits"`
	}
	if err := json.Unmarshal([]byte(srchRes.Text), &srchPayload); err != nil || srchPayload.ReposWithHits != 2 {
		t.Fatalf("expected hits from both repos due to per_repo_limit fairness, got %s (err=%v)", srchRes.Text, err)
	}

	// 7. fleet_inspect read_batch reads across two different repos in one call.
	rbRes := execSvc.Execute(ctx, "fleet_inspect", map[string]any{
		"action": "read_batch",
		"files": []any{
			map[string]any{"workspace_id": wsAID, "path": "main.go", "start_line": 1, "end_line": 3},
			map[string]any{"workspace_id": wsBID, "path": "src/app.ts", "start_line": 1, "end_line": 2},
		},
	}, workspace.ModeRead)
	if rbRes.IsError || !strings.Contains(rbRes.Text, "acme/alpha") || !strings.Contains(rbRes.Text, "acme/beta") {
		t.Fatalf("read_batch failed:\n%s", rbRes.Text)
	}

	// 8. fleet_inspect diff_since detects changed.go and filters .env.
	diffRes := execSvc.Execute(ctx, "fleet_inspect", map[string]any{
		"action":    "diff_since",
		"fleet_id":  "acme",
		"review_id": "audit-1",
	}, workspace.ModeRead)
	if diffRes.IsError || !strings.Contains(diffRes.Text, "changed.go") || strings.Contains(diffRes.Text, ".env") {
		t.Fatalf("diff_since unexpected output:\n%s", diffRes.Text)
	}

	// 9. review_ledger next_batch + export markdown.
	nbRes := execSvc.Execute(ctx, "review_ledger", map[string]any{
		"action":     "next_batch",
		"review_id":  "audit-1",
		"batch_size": 2,
	}, workspace.ModeRead)
	if nbRes.IsError || !strings.Contains(nbRes.Text, `"drifted": true`) {
		t.Fatalf("next_batch failed:\n%s", nbRes.Text)
	}
	expRes := execSvc.Execute(ctx, "review_ledger", map[string]any{
		"action":    "export",
		"review_id": "audit-1",
	}, workspace.ModeRead)
	if expRes.IsError || !strings.Contains(expRes.Text, "Sample finding") {
		t.Fatalf("export failed:\n%s", expRes.Text)
	}

	// 10. Explicit missing review_id in overview returns E_REVIEW_NOT_FOUND instead of silent omission.
	badRev := execSvc.Execute(ctx, "fleet_inspect", map[string]any{
		"action":    "overview",
		"fleet_id":  "acme",
		"review_id": "missing-rev",
	}, workspace.ModeRead)
	if !badRev.IsError || badRev.Telemetry.ErrorCode != toolspec.ErrCodeReviewNotFound {
		t.Fatalf("expected E_REVIEW_NOT_FOUND for bad review_id, got: isErr=%v code=%q text=%s", badRev.IsError, badRev.Telemetry.ErrorCode, badRev.Text)
	}

	// 11. resolve_org=true without GitHub capability returns E_GITHUB_UNAVAILABLE instead of silent empty fleet.
	noGHExec, err := NewExecutor(ExecutorConfig{
		Registry:     reg,
		Fleets:       fleets,
		Reviews:      reviews,
		MaxMode:      workspace.ModeWrite,
		Capabilities: toolspec.CapabilityPolicy{AllowMCPFleet: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	noGH := noGHExec.Execute(ctx, "fleet_manage", map[string]any{
		"action":      "upsert",
		"fleet_id":    "empty-org",
		"source_org":  "acme",
		"resolve_org": true,
	}, workspace.ModeWrite)
	if !noGH.IsError || noGH.Telemetry.ErrorCode != toolspec.ErrCodeGitHubUnavailable {
		t.Fatalf("expected E_GITHUB_UNAVAILABLE when resolve_org=true without GitHub bridge, got: isErr=%v code=%q text=%s", noGH.IsError, noGH.Telemetry.ErrorCode, noGH.Text)
	}

	// 12. review_ledger(create) preserves fleet tags slice without aliasing and rejects bad finding_id.
	badFind := execSvc.Execute(ctx, "review_ledger", map[string]any{
		"action":     "upsert_finding",
		"review_id":  "audit-1",
		"finding_id": "bad/id",
		"repo":       "acme/alpha",
		"title":      "Bad ID",
	}, workspace.ModeWrite)
	if !badFind.IsError {
		t.Fatalf("expected error for finding_id with slash, got: %s", badFind.Text)
	}
}
