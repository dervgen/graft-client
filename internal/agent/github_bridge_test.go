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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func TestLocalGitHubBridgeAPIAllowlistAndGuards(t *testing.T) {
	var deletedRef string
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
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/pulls/7/files":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"filename": "main.go", "additions": 3, "deletions": 1, "changes": 4}})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v3/repos/acme/allowed/pulls/7/merge":
			_ = json.NewEncoder(w).Encode(map[string]any{"merged": true, "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "message": "merged"})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v3/repos/acme/allowed/git/refs/heads/"):
			deletedRef = r.URL.Path
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/allowed/issues":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"number": 1, "title": "Bug", "state": "open", "user": map[string]any{"login": "bob"}},
				{"number": 7, "title": "PR not issue", "state": "open", "pull_request": map[string]any{}},
			})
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

	// 2. Allowlist blocks clone of other/blocked.
	if _, err := br.CloneRepo(context.Background(), tools.GitHubCloneRequest{
		RepoURL: srv.URL + "/other/blocked",
	}); !errors.Is(err, tools.ErrGitHubForbidden) {
		t.Fatalf("expected ErrGitHubForbidden for blocked repo, got %v", err)
	}

	// 3. PRStatus populates reviews, comments, and files.
	info, _, err := br.PRStatus(context.Background(), tools.GitHubPRStatusRequest{
		WorkspaceID:     "ws_gh",
		IncludeReviews:  true,
		IncludeComments: true,
		IncludeFiles:    true,
	})
	if err != nil {
		t.Fatalf("PRStatus: %v", err)
	}
	if info.Number != 7 || len(info.Reviews) != 1 || len(info.IssueComments) != 1 || len(info.Files) != 1 {
		t.Fatalf("unexpected PRStatus: %+v", info)
	}

	// 4. SubmitPR rejects immutable baseline and protected branch main.
	if _, err := br.SubmitPR(context.Background(), tools.GitHubSubmitPRRequest{
		WorkspaceID: "ws_gh_base",
		Branch:      "feat/x",
		Title:       "nope",
	}); !errors.Is(err, tools.ErrGitHubBaselineImmutable) {
		t.Fatalf("expected ErrGitHubBaselineImmutable, got %v", err)
	}
	if _, err := br.SubmitPR(context.Background(), tools.GitHubSubmitPRRequest{
		WorkspaceID: "ws_gh",
		Branch:      "main",
		Title:       "nope",
	}); !errors.Is(err, tools.ErrGitHubProtectedBranch) {
		t.Fatalf("expected ErrGitHubProtectedBranch, got %v", err)
	}

	// 5. MergePR merges and deletes non-protected head branch.
	mRes, err := br.MergePR(context.Background(), tools.GitHubMergePRRequest{
		WorkspaceID:  "ws_gh",
		PullNumber:   7,
		SHA:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		DeleteBranch: true,
	})
	if err != nil || !mRes.Merged || !mRes.BranchDeleted || !strings.Contains(deletedRef, "feat") {
		t.Fatalf("unexpected MergePR result: %+v deletedRef=%q err=%v", mRes, deletedRef, err)
	}

	// 6. Issues filters out PR entries.
	iss, err := br.Issues(context.Background(), tools.GitHubIssuesRequest{WorkspaceID: "ws_gh"})
	if err != nil || iss.Count != 1 || iss.Issues[0].Number != 1 {
		t.Fatalf("unexpected Issues result: %+v err=%v", iss, err)
	}

	// 7. PostPRComment posts body.
	cRes, err := br.PostPRComment(context.Background(), tools.GitHubPostPRCommentRequest{
		WorkspaceID: "ws_gh",
		PullNumber:  7,
		Body:        "ship it",
	})
	if err != nil || cRes.CommentID != 99 || postedComment != "ship it" {
		t.Fatalf("unexpected PostPRComment: %+v posted=%q err=%v", cRes, postedComment, err)
	}

	// 8. Rebase handles clean rebase on a real local git repository.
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

	// 9. Non-conflict rebase failure (missing ref) returns ErrGitHubAPI, not ErrGitHubRebaseConflict.
	badRes, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "start",
		Onto:        "nonexistent-branch",
	})
	if !errors.Is(err, tools.ErrGitHubAPI) || errors.Is(err, tools.ErrGitHubRebaseConflict) || badRes.Status != "error" {
		t.Fatalf("expected ErrGitHubAPI status=error for missing onto ref, got res=%+v err=%v", badRes, err)
	}

	// 10. Real conflict populates ConflictFiles and UnresolvedFiles and aborts cleanly.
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

	cfRes, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "start",
		Onto:        "main",
	})
	if !errors.Is(err, tools.ErrGitHubRebaseConflict) || cfRes.Status != "conflict" {
		t.Fatalf("expected ErrGitHubRebaseConflict status=conflict, got res=%+v err=%v", cfRes, err)
	}
	if !slices.Contains(cfRes.ConflictFiles, "conflict.txt") || !slices.Contains(cfRes.UnresolvedFiles, "conflict.txt") {
		t.Fatalf("expected conflict.txt in ConflictFiles & UnresolvedFiles, got %+v", cfRes)
	}
	abRes, err := br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "abort",
	})
	if err != nil || abRes.Status != "aborted" {
		t.Fatalf("expected rebase abort ok, got res=%+v err=%v", abRes, err)
	}

	// 11. Non-conflict rebase failure caused by missing git identity returns ErrGitHubAPI.
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_COMMITTER_NAME", "")
	t.Setenv("GIT_COMMITTER_EMAIL", "")
	t.Setenv("EMAIL", "")
	runGit("config", "--unset", "user.name")
	runGit("config", "--unset", "user.email")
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
	_, _ = br.Rebase(context.Background(), tools.GitHubRebaseRequest{
		WorkspaceID: "ws_gh",
		Action:      "abort",
	})
}
