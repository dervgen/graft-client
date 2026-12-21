package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

type stubFleetGitHub struct {
	listRepos []tools.GitHubRepoSummary
	cloneFn   func(ctx context.Context, req tools.GitHubCloneRequest) (workspace.Workspace, error)
}

func (s *stubFleetGitHub) ListRepos(context.Context, tools.GitHubListReposRequest) ([]tools.GitHubRepoSummary, error) {
	return s.listRepos, nil
}

func (s *stubFleetGitHub) CloneRepo(ctx context.Context, req tools.GitHubCloneRequest) (workspace.Workspace, error) {
	return s.cloneFn(ctx, req)
}

func (s *stubFleetGitHub) PRStatus(context.Context, tools.GitHubPRStatusRequest) (*tools.GitHubPRInfo, workspace.Workspace, error) {
	return nil, workspace.Workspace{}, errors.New("unused")
}

func (s *stubFleetGitHub) SubmitPR(context.Context, tools.GitHubSubmitPRRequest) (tools.GitHubSubmitPRResult, error) {
	return tools.GitHubSubmitPRResult{}, errors.New("unused")
}

func (s *stubFleetGitHub) MergePR(context.Context, tools.GitHubMergePRRequest) (tools.GitHubMergePRResult, error) {
	return tools.GitHubMergePRResult{}, errors.New("unused")
}

func (s *stubFleetGitHub) Rebase(context.Context, tools.GitHubRebaseRequest) (tools.GitHubRebaseResult, error) {
	return tools.GitHubRebaseResult{}, errors.New("unused")
}

func (s *stubFleetGitHub) Issues(context.Context, tools.GitHubIssuesRequest) (tools.GitHubIssuesResult, error) {
	return tools.GitHubIssuesResult{}, errors.New("unused")
}

func (s *stubFleetGitHub) PostPRComment(context.Context, tools.GitHubPostPRCommentRequest) (tools.GitHubPostPRCommentResult, error) {
	return tools.GitHubPostPRCommentResult{}, errors.New("unused")
}

func runGitAt(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestLocalFleetSyncBridgeFetchCloneRefreshAndGuards(t *testing.T) {
	// Build a local bare remote + initial baseline clone + working pusher clone.
	tmp := t.TempDir()
	bareDir := filepath.Join(tmp, "alpha.git")
	workDir := filepath.Join(tmp, "work")
	baseDir := filepath.Join(tmp, "base")
	if err := os.MkdirAll(bareDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitAt(t, bareDir, "init", "--bare", "-b", "main")
	initFixtureGitRepo(t, workDir, "v1\n")
	runGitAt(t, workDir, "remote", "add", "origin", bareDir)
	runGitAt(t, workDir, "push", "-u", "origin", "main")
	runGitAt(t, tmp, "clone", bareDir, baseDir)
	sha1 := runGitAt(t, baseDir, "rev-parse", "HEAD")

	// Serve bareDir over smart HTTP so gitx's protocol.file.allow=never stays enforced
	// and we verify transient Basic Authorization header injection on git fetch.
	var sawBasicAuth atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") {
			sawBasicAuth.Store(true)
		}
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/info/refs") && r.URL.Query().Get("service") == "git-upload-pack":
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			header := "# service=git-upload-pack\n"
			if _, wErr := fmt.Fprintf(w, "%04x%s0000", len(header)+4, header); wErr != nil {
				return
			}
			cmd := exec.Command("git", "upload-pack", "--stateless-rpc", "--advertise-refs", bareDir)
			cmd.Stdout = w
			if err := cmd.Run(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git-upload-pack"):
			w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
			cmd := exec.Command("git", "upload-pack", "--stateless-rpc", bareDir)
			cmd.Stdin = r.Body
			cmd.Stdout = w
			if err := cmd.Run(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	runGitAt(t, baseDir, "remote", "set-url", "origin", srv.URL+"/acme/alpha")

	stateDir := t.TempDir()
	store, err := NewGitHostStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := store.Add(AddGitAccountInput{
		Provider:      ProviderGitHub,
		Host:          srv.URL,
		Label:         "Mock",
		Token:         "ghp_" + "fleettesttoken123456",
		RepoAllowlist: []string{"acme/*"},
		IsDefault:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Advance remote to v2 so the first sync fetches a new commit.
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitAt(t, workDir, "add", "README.md")
	runGitAt(t, workDir, "commit", "-m", "v2")
	runGitAt(t, workDir, "push", "origin", "main")
	sha2 := runGitAt(t, workDir, "rev-parse", "HEAD")

	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	if err := reg.Register(workspace.Workspace{
		ID:         "fl_alpha_000001",
		Repo:       "acme/alpha",
		RepoURL:    srv.URL + "/acme/alpha",
		BoundKeyID: acc.ID,
		Branch:     "main",
		BaseSHA:    sha1,
		Root:       baseDir,
		Mode:       workspace.ModeRead,
		Kind:       workspace.KindBaseline,
		Immutable:  true,
		CreatedAt:  now,
		ExpiresAt:  now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	fleets, err := workspace.NewFleetStore(filepath.Join(stateDir, "fleets"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fleets.Upsert(workspace.Fleet{
		ID:           "flt_core",
		Name:         "Core",
		SourceOrg:    "acme",
		ExcludeRepos: []string{"acme/ignored"},
		DefaultRef:   "main",
		Repos: []workspace.FleetRepo{
			{
				Repo:        "acme/alpha",
				RepoURL:     "https://github.com/acme/alpha",
				WorkspaceID: "fl_alpha_000001",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	stubGH := &stubFleetGitHub{
		listRepos: []tools.GitHubRepoSummary{
			{Host: "https://github.com", FullName: "acme/beta", Name: "beta", DefaultBranch: "main"},
			{Host: "https://github.com", FullName: "acme/ignored", Name: "ignored", DefaultBranch: "main"},
		},
		cloneFn: func(_ context.Context, req tools.GitHubCloneRequest) (workspace.Workspace, error) {
			if strings.HasSuffix(req.RepoURL, "/beta") {
				ws := workspace.Workspace{
					ID:        "ws_beta_cloned",
					Repo:      "acme/beta",
					RepoURL:   req.RepoURL,
					Branch:    "main",
					BaseSHA:   "cccccccccccccccccccccccccccccccccccccccc",
					Root:      t.TempDir(),
					Mode:      workspace.ModeRead,
					Kind:      workspace.KindBaseline,
					Immutable: true,
					CreatedAt: now,
					ExpiresAt: now.Add(time.Hour),
				}
				if rErr := reg.Register(ws); rErr != nil {
					return workspace.Workspace{}, rErr
				}
				return ws, nil
			}
			return workspace.Workspace{}, errors.New("unexpected clone url: " + req.RepoURL)
		},
	}

	ghLocal := newLocalGitHubBridge(tmp, reg, store)
	br := newLocalFleetSyncBridge(tmp, fleets, reg, stubGH, ghLocal)
	defer br.Close()

	// Guards: missing fleet, read-only ceiling, unsafe ref, invalid TTL.
	if _, err := br.StartSync(context.Background(), tools.FleetSyncRequest{FleetID: "missing"}); !errors.Is(err, tools.ErrFleetNotFound) {
		t.Fatalf("expected ErrFleetNotFound, got %v", err)
	}
	if _, err := br.StartSync(context.Background(), tools.FleetSyncRequest{FleetID: "flt_core", CallerMax: workspace.ModeRead}); !errors.Is(err, tools.ErrGitHubForbidden) {
		t.Fatalf("expected ErrGitHubForbidden, got %v", err)
	}
	if _, err := br.StartSync(context.Background(), tools.FleetSyncRequest{FleetID: "flt_core", RefOverride: "--exec"}); !errors.Is(err, tools.ErrGitHubInvalid) {
		t.Fatalf("expected ErrGitHubInvalid for unsafe ref, got %v", err)
	}
	if _, err := br.StartSync(context.Background(), tools.FleetSyncRequest{FleetID: "flt_core", TTL: "bad"}); !errors.Is(err, tools.ErrGitHubInvalid) {
		t.Fatalf("expected ErrGitHubInvalid for bad TTL, got %v", err)
	}

	// First sync refreshes org (adds acme/beta, skips acme/ignored), fetches alpha v1->v2, clones beta.
	res1, err := br.StartSync(context.Background(), tools.FleetSyncRequest{
		FleetID:     "flt_core",
		RefreshOrg:  true,
		WaitSeconds: 10,
		CallerMax:   workspace.ModeWrite,
	})
	if err != nil {
		t.Fatalf("StartSync #1: %v", err)
	}
	if res1.Status != "completed" || res1.Total != 2 || res1.Succeeded != 2 || res1.Failed != 0 {
		t.Fatalf("unexpected sync #1 result: %+v", res1)
	}
	if gotSHA := runGitAt(t, baseDir, "rev-parse", "HEAD"); gotSHA != sha2 {
		t.Fatalf("expected alpha baseline at %s, got %s", sha2, gotSHA)
	}
	if !sawBasicAuth.Load() {
		t.Fatal("expected git fetch to send Basic Authorization header")
	}

	// GetSyncStatus returns latest job for fleet.
	latest, ok := br.GetSyncStatus("flt_core", "")
	if !ok || latest.SyncID != res1.SyncID {
		t.Fatalf("unexpected GetSyncStatus: ok=%v latest=%+v want=%s", ok, latest, res1.SyncID)
	}

	// Second filtered sync on alpha reports unchanged.
	res2, err := br.StartSync(context.Background(), tools.FleetSyncRequest{
		FleetID:     "flt_core",
		ReposFilter: []string{"alpha"},
		WaitSeconds: 10,
		CallerMax:   workspace.ModeWrite,
	})
	if err != nil {
		t.Fatalf("StartSync #2: %v", err)
	}
	if res2.Status != "completed" || res2.Total != 1 || res2.Unchanged != 1 {
		t.Fatalf("expected unchanged sync #2, got %+v", res2)
	}

	savedFleet, err := fleets.Get("flt_core")
	if err != nil || len(savedFleet.Repos) != 2 {
		t.Fatalf("expected persisted fleet with 2 repos, got %+v err=%v", savedFleet, err)
	}
}
