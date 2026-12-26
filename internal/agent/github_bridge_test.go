package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

func TestParseGitHubRepoURLAndLoopbackHardening(t *testing.T) {
	for _, bad := range []string{
		"",
		"acme/..",
		"acme/.",
		"acme/.git",
		"acme/app?x=1",
		"acme/app#frag",
		"acme/app\\evil",
		"https://github.com/acme/app/extra",
		"https://github.com/acme/..",
		"https://user:pass@github.com/acme/app",
		"http://example.com/acme/app",
	} {
		if _, _, _, err := parseGitHubRepoURL(bad); !errors.Is(err, tools.ErrGitHubInvalid) {
			t.Errorf("parseGitHubRepoURL(%q) expected ErrGitHubInvalid, got %v", bad, err)
		}
	}
	host, owner, repo, err := parseGitHubRepoURL("https://github.com:443/acme/app.git")
	if err != nil || host != "https://github.com" || owner != "acme" || repo != "app" {
		t.Fatalf("unexpected :443 parse: (%q, %q, %q, %v)", host, owner, repo, err)
	}
	host2, owner2, repo2, err := parseGitHubRepoURL("http://127.0.0.2:8080/acme/app")
	if err != nil || host2 != "http://127.0.0.2:8080" || owner2 != "acme" || repo2 != "app" {
		t.Fatalf("unexpected 127.0.0.2 parse: (%q, %q, %q, %v)", host2, owner2, repo2, err)
	}
	if !IsLoopbackURL("http://127.0.0.1:18790") || !IsLoopbackURL("http://[::1]:8790") || IsLoopbackURL("https://graft.example.com") {
		t.Fatal("IsLoopbackURL mismatch")
	}
	b := newLocalGitHubBridge(t.TempDir(), workspace.NewRegistry(), nil)
	if got := b.apiBaseURL("https://github.com:443"); got != "https://api.github.com" {
		t.Fatalf("apiBaseURL(:443) = %q", got)
	}
}

func TestLocalGitHubBridgeAPIAllowlistAndGuards(t *testing.T) {
	var deletedEscapedPath string
	var postedComment string
	var seenAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/user/repos":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"full_name": "acme/allowed", "name": "allowed", "default_branch": "main", "owner": map[string]any{"login": "acme"}},
				{"full_name": "other/blocked", "name": "blocked", "default_branch": "main", "owner": map[string]any{"login": "other"}},
				{"full_name": "acme/archived", "name": "archived", "archived": true, "owner": map[string]any{"login": "acme"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed":
			_ = json.NewEncoder(w).Encode(map[string]any{"default_branch": "main"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/pulls/7":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 7, "title": "Feat 7", "state": "open", "html_url": "http://127.0.0.1/acme/allowed/pull/7",
				"head": map[string]any{"ref": "feat/7", "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
				"base": map[string]any{"ref": "main"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/pulls/7/reviews":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 11, "state": "APPROVED", "user": map[string]any{"login": "rev"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/issues/7/comments":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 22, "body": "lgtm", "user": map[string]any{"login": "alice"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/pulls/7/comments":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 33, "path": "main.go", "line": 10, "body": "nit", "user": map[string]any{"login": "bob"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/pulls/7/files":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"filename": "main.go", "additions": 3, "deletions": 1, "changes": 4}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/commits/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/check-runs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"check_runs": []map[string]any{
					{"status": "completed", "conclusion": "success"},
					{"status": "in_progress", "conclusion": ""},
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v3/repos/acme/allowed/pulls/7/merge":
			_ = json.NewEncoder(w).Encode(map[string]any{"merged": true, "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "message": "merged"})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v3/repos/acme/allowed/git/refs/heads/"):
			deletedEscapedPath = r.URL.EscapedPath()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/issues":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"number": 1, "title": "Bug", "state": "open", "user": map[string]any{"login": "bob"}},
				{"number": 7, "title": "PR not issue", "state": "open", "pull_request": map[string]any{}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/issues/1":
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 1, "title": "Bug", "state": "open", "user": map[string]any{"login": "bob"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/issues/1/comments":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 44, "body": "repro", "user": map[string]any{"login": "carol"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v3/repos/acme/allowed/issues/7/comments":
			var body struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			postedComment = body.Body
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 99, "html_url": "http://127.0.0.1/c/99", "body": body.Body})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	store, err := NewGitHostStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := store.Add(AddGitAccountInput{
		Provider:      ProviderGitHub,
		Host:          srv.URL,
		Label:         "Loopback Mock GH",
		Token:         "ghp_" + "mocktoken1234567890",
		RepoAllowlist: []string{"acme/*"},
		IsDefault:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	repoDir := filepath.Join(t.TempDir(), "allowed")
	initFixtureGitRepo(t, repoDir, "v1\n")
	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	if err := reg.Register(workspace.Workspace{
		ID:           "ws_gh",
		Repo:         "acme/allowed",
		RepoURL:      srv.URL + "/acme/allowed",
		BoundKeyID:   acc.ID,
		Branch:       "feat/7",
		PRNumber:     7,
		PRHeadBranch: "feat/7",
		PRBaseBranch: "main",
		Root:         repoDir,
		Mode:         workspace.ModeExec,
		Kind:         workspace.KindSession,
		CreatedAt:    now,
		ExpiresAt:    now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:         "ws_gh_base",
		Repo:       "acme/allowed",
		RepoURL:    srv.URL + "/acme/allowed",
		BoundKeyID: acc.ID,
		Branch:     "main",
		Root:       repoDir,
		Mode:       workspace.ModeRead,
		Kind:       workspace.KindBaseline,
		Immutable:  true,
		CreatedAt:  now,
		ExpiresAt:  now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	br := newLocalGitHubBridge(t.TempDir(), reg, store)

	// 1. ListRepos filters archived and non-allowlisted repos.
	repos, err := br.ListRepos(context.Background(), tools.GitHubListReposRequest{})
	if err != nil {
		t.Fatalf("ListRepos: %v", err)
	}
	if len(repos) != 1 || repos[0].FullName != "acme/allowed" || !repos[0].AlreadyMirrored {
		t.Fatalf("unexpected repos: %+v", repos)
	}
	if !strings.HasPrefix(seenAuth, "Bearer ghp_") {
		t.Fatalf("expected Bearer auth header, got %q", seenAuth)
	}

	// 2. Allowlist blocks clone of other/blocked; invalid TTL rejected.
	if _, err := br.CloneRepo(context.Background(), tools.GitHubCloneRequest{
		RepoURL: srv.URL + "/other/blocked",
	}); !errors.Is(err, tools.ErrGitHubForbidden) {
		t.Fatalf("expected ErrGitHubForbidden for blocked repo, got %v", err)
	}
	if _, err := br.CloneRepo(context.Background(), tools.GitHubCloneRequest{
		RepoURL: srv.URL + "/acme/allowed",
		TTL:     "not-a-duration",
	}); !errors.Is(err, tools.ErrGitHubInvalid) {
		t.Fatalf("expected ErrGitHubInvalid for bad TTL, got %v", err)
	}

	// 3. PRStatus populates reviews, issue & review comments, files, and checks summary.
	info, _, err := br.PRStatus(context.Background(), tools.GitHubPRStatusRequest{
		WorkspaceID:     "ws_gh",
		IncludeReviews:  true,
		IncludeComments: true,
		IncludeFiles:    true,
	})
	if err != nil {
		t.Fatalf("PRStatus: %v", err)
	}
	if info.Number != 7 || len(info.Reviews) != 1 || len(info.IssueComments) != 1 || len(info.ReviewComments) != 1 || len(info.Files) != 1 {
		t.Fatalf("unexpected PRStatus: %+v", info)
	}
	if info.ChecksSummary != "total=2 success=1 pending=1 failure=0" {
		t.Fatalf("unexpected ChecksSummary: %q", info.ChecksSummary)
	}

	// 4. SubmitPR rejects immutable baseline, invalid branch, and protected branch main.
	if _, err := br.SubmitPR(context.Background(), tools.GitHubSubmitPRRequest{
		WorkspaceID: "ws_gh_base",
		Branch:      "feat/x",
		Title:       "nope",
	}); !errors.Is(err, tools.ErrGitHubBaselineImmutable) {
		t.Fatalf("expected ErrGitHubBaselineImmutable, got %v", err)
	}
	if _, err := br.SubmitPR(context.Background(), tools.GitHubSubmitPRRequest{
		WorkspaceID: "ws_gh",
		Branch:      "bad..branch",
		Title:       "nope",
	}); !errors.Is(err, tools.ErrGitHubInvalid) {
		t.Fatalf("expected ErrGitHubInvalid for invalid branch, got %v", err)
	}
	if _, err := br.SubmitPR(context.Background(), tools.GitHubSubmitPRRequest{
		WorkspaceID: "ws_gh",
		Branch:      "main",
		Title:       "nope",
	}); !errors.Is(err, tools.ErrGitHubProtectedBranch) {
		t.Fatalf("expected ErrGitHubProtectedBranch, got %v", err)
	}

	// 5. MergePR preserves literal slash in ref path (never %2F) and marks PRState merged.
	mRes, err := br.MergePR(context.Background(), tools.GitHubMergePRRequest{
		WorkspaceID:  "ws_gh",
		PullNumber:   7,
		SHA:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		DeleteBranch: true,
	})
	if err != nil || !mRes.Merged || !mRes.BranchDeleted {
		t.Fatalf("unexpected MergePR result: %+v err=%v", mRes, err)
	}
	if deletedEscapedPath != "/api/v3/repos/acme/allowed/git/refs/heads/feat/7" {
		t.Fatalf("expected unescaped slash in ref delete path, got %q", deletedEscapedPath)
	}
	if updatedWS, gErr := reg.Get("ws_gh"); gErr != nil || updatedWS.PRState != "merged" {
		t.Fatalf("expected ws_gh PRState=merged, got %+v err=%v", updatedWS, gErr)
	}

	// 6. Issues filters out PR entries and fetches comments on single-issue lookup.
	iss, err := br.Issues(context.Background(), tools.GitHubIssuesRequest{WorkspaceID: "ws_gh"})
	if err != nil || iss.Count != 1 || iss.Issues[0].Number != 1 {
		t.Fatalf("unexpected Issues result: %+v err=%v", iss, err)
	}
	single, err := br.Issues(context.Background(), tools.GitHubIssuesRequest{WorkspaceID: "ws_gh", IssueNumber: 1})
	if err != nil || single.Issue == nil || len(single.Issue.Comments) != 1 {
		t.Fatalf("unexpected single issue comments: %+v err=%v", single, err)
	}

	// 7. PostPRComment rejects immutable baseline and oversized body, posts valid body.
	if _, err := br.PostPRComment(context.Background(), tools.GitHubPostPRCommentRequest{
		WorkspaceID: "ws_gh_base",
		PullNumber:  7,
		Body:        "blocked",
	}); !errors.Is(err, tools.ErrGitHubBaselineImmutable) {
		t.Fatalf("expected ErrGitHubBaselineImmutable on comment, got %v", err)
	}
	if _, err := br.PostPRComment(context.Background(), tools.GitHubPostPRCommentRequest{
		WorkspaceID: "ws_gh",
		PullNumber:  7,
		Body:        strings.Repeat("a", maxGitHubCommentBytes+1),
	}); !errors.Is(err, tools.ErrGitHubInvalid) {
		t.Fatalf("expected ErrGitHubInvalid for oversized comment, got %v", err)
	}
	cRes, err := br.PostPRComment(context.Background(), tools.GitHubPostPRCommentRequest{
		WorkspaceID: "ws_gh",
		PullNumber:  7,
		Body:        "ship it",
	})
	if err != nil || cRes.CommentID != 99 || postedComment != "ship it" {
		t.Fatalf("unexpected PostPRComment: %+v posted=%q err=%v", cRes, postedComment, err)
	}

	// 8. Rebase handles clean rebase, missing ref, conflict (via Executor too), in-progress guard, unresolved markers, and missing identity.
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, gErr := cmd.CombinedOutput(); gErr != nil {
			t.Fatalf("git %v: %v\n%s", args, gErr, string(out))
		}
	}
	runGit("checkout", "-b", "feat/rb")
	if err := os.WriteFile(filepath.Join(repoDir, "feat.txt"), []byte("feat\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "feat.txt")
	runGit("commit", "-m", "feat")
	runGit("checkout", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "main2.txt"), []byte("main2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "main2.txt")
	runGit("commit", "-m", "main2")
	runGit("checkout", "feat/rb")

	rbRes, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "start",
		Onto:        "main",
	})
	if err != nil || rbRes.Status != "clean" {
		t.Fatalf("unexpected Rebase result: %+v err=%v", rbRes, err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "main2.txt")); err != nil {
		t.Fatalf("expected main2.txt after clean rebase: %v", err)
	}

	// Non-conflict failure (missing ref) returns ErrGitHubAPI.
	badRes, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "start",
		Onto:        "nonexistent-branch",
	})
	if !errors.Is(err, tools.ErrGitHubAPI) || errors.Is(err, tools.ErrGitHubRebaseConflict) || badRes.Status != "error" {
		t.Fatalf("expected ErrGitHubAPI status=error for missing onto ref, got res=%+v err=%v", badRes, err)
	}

	// Real conflict populates ConflictFiles/UnresolvedFiles, surfaces through Executor, blocks duplicate start & continue with markers, and aborts cleanly.
	runGit("checkout", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "conflict.txt"), []byte("main line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "conflict.txt")
	runGit("commit", "-m", "main conflict")
	runGit("checkout", "-b", "feat/cf", "HEAD~1")
	if err := os.WriteFile(filepath.Join(repoDir, "conflict.txt"), []byte("feat line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "conflict.txt")
	runGit("commit", "-m", "feat conflict")

	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{
		Registry: reg,
		GitHub:   br,
		MaxMode:  workspace.ModeExec,
		Capabilities: toolspec.CapabilityPolicy{
			AllowMCPGitHub: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer execSvc.Close()

	cfCall := execSvc.Execute(context.Background(), "github_rebase", map[string]any{
		"workspace_id": "ws_gh",
		"action":       "start",
		"onto":         "main",
	}, workspace.ModeExec)
	if !cfCall.IsError || cfCall.Telemetry.ErrorCode != toolspec.ErrCodeRebaseConflict || !strings.Contains(cfCall.Text, "conflict.txt") {
		t.Fatalf("expected structured conflict result from Executor, got %+v", cfCall)
	}

	if _, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "start",
		Onto:        "main",
	}); !errors.Is(err, tools.ErrGitHubRebaseInProgress) {
		t.Fatalf("expected ErrGitHubRebaseInProgress, got %v", err)
	}
	if _, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "continue",
	}); !errors.Is(err, tools.ErrGitHubConflictUnresolved) {
		t.Fatalf("expected ErrGitHubConflictUnresolved, got %v", err)
	}

	abRes, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "abort",
	})
	if err != nil || abRes.Status != "aborted" {
		t.Fatalf("expected rebase abort ok, got res=%+v err=%v", abRes, err)
	}

	// Non-conflict rebase failure caused by missing git identity returns ErrGitHubAPI.
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_COMMITTER_NAME", "")
	t.Setenv("GIT_COMMITTER_EMAIL", "")
	t.Setenv("EMAIL", "")
	runGit("config", "--unset", "user.name")
	runGit("config", "--unset", "user.email")
	runGit("config", "user.useConfigOnly", "true")
	runGit("checkout", "-b", "feat/noid", "feat/rb")
	if err := os.WriteFile(filepath.Join(repoDir, "noid.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "noid.txt")
	runGit("commit", "-m", "noid")
	noIDRes, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "start",
		Onto:        "main",
	})
	if !errors.Is(err, tools.ErrGitHubAPI) || errors.Is(err, tools.ErrGitHubRebaseConflict) || noIDRes.Status != "error" {
		t.Fatalf("expected ErrGitHubAPI status=error for missing committer identity, got res=%+v err=%v", noIDRes, err)
	}
	if _, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "abort",
	}); err != nil {
		t.Fatalf("rebase abort after identity error: %v", err)
	}
}

func TestLocalGitHubBridgeRebaseContinueStagesResolvedConflicts(t *testing.T) {
	repoDir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		res, err := gitx.Run(context.Background(), gitx.Options{Dir: repoDir}, args...)
		if err != nil {
			t.Fatalf("git %v: %v (stderr=%s)", args, err, res.Stderr)
		}
		return res.Stdout
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Graft Tester")
	runGit("config", "user.email", "tester@example.com")
	if err := os.WriteFile(filepath.Join(repoDir, "conflict.txt"), []byte("base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "conflict.txt")
	runGit("commit", "-m", "init")

	runGit("checkout", "-b", "feat/resolve")
	if err := os.WriteFile(filepath.Join(repoDir, "conflict.txt"), []byte("feature\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "conflict.txt")
	runGit("commit", "-m", "feat change")

	runGit("checkout", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "conflict.txt"), []byte("main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "conflict.txt")
	runGit("commit", "-m", "main change")

	runGit("checkout", "feat/resolve")
	// Unrelated untracked file must NOT be staged by rebase continue.
	if err := os.WriteFile(filepath.Join(repoDir, "untracked.txt"), []byte("keep-untracked\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:     "ws_rb",
		Repo:   "owner/repo",
		Branch: "feat/resolve",
		Root:   repoDir,
		Mode:   workspace.ModeExec,
	}); err != nil {
		t.Fatal(err)
	}
	br := &localGitHubBridge{registry: reg}

	// Start rebase -> conflict on conflict.txt.
	startRes, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_rb",
		Action:      "start",
		Onto:        "main",
	})
	if !errors.Is(err, tools.ErrGitHubRebaseConflict) || startRes.Status != "conflict" {
		t.Fatalf("expected conflict on start, got res=%+v err=%v", startRes, err)
	}

	// Continue before removing markers must still fail closed.
	if _, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_rb",
		Action:      "continue",
	}); !errors.Is(err, tools.ErrGitHubConflictUnresolved) {
		t.Fatalf("expected ErrGitHubConflictUnresolved before resolution, got %v", err)
	}

	// Resolve conflict.txt in-place (simulating sandboxed edit_file without git add).
	if err := os.WriteFile(filepath.Join(repoDir, "conflict.txt"), []byte("resolved\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	contRes, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_rb",
		Action:      "continue",
	})
	if err != nil || contRes.Status != "continued" {
		t.Fatalf("expected rebase continue to auto-stage resolved conflict and succeed, got res=%+v err=%v", contRes, err)
	}

	gotBytes, err := os.ReadFile(filepath.Join(repoDir, "conflict.txt"))
	if err != nil || string(gotBytes) != "resolved\n" {
		t.Fatalf("expected conflict.txt='resolved\\n', got %q err=%v", string(gotBytes), err)
	}
	stOut := strings.TrimSpace(runGit("status", "--porcelain"))
	if stOut != "?? untracked.txt" {
		t.Fatalf("expected only untracked.txt remaining in git status, got %q", stOut)
	}
	// Verify main is now an ancestor of HEAD.
	runGit("merge-base", "--is-ancestor", "main", "HEAD")
}
