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
	"sync"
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

func TestFetchBaselineSmartHTTPAndDirtyGuard(t *testing.T) {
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
	ghLocal := newLocalGitHubBridge(tmp, reg, store)

	// Canonical URL fetch works even if local origin points elsewhere.
	runGitAt(t, baseDir, "remote", "set-url", "origin", "https://blocked.invalid/evil/repo.git")
	prev, next, updated, err := ghLocal.fetchBaseline(context.Background(), "fl_alpha_000001", "", "", time.Hour)
	if err != nil {
		t.Fatalf("fetchBaseline: %v", err)
	}
	if prev != sha1 || next != sha2 || updated.SyncGeneration != 1 || updated.SyncedAt.IsZero() {
		t.Fatalf("unexpected fetchBaseline result: prev=%s next=%s ws=%+v", prev, next, updated)
	}
	if !sawBasicAuth.Load() {
		t.Fatal("expected git fetch to send Basic Authorization header")
	}

	// Dirty baseline is rejected cleanly.
	if err := os.WriteFile(filepath.Join(baseDir, "dirty.txt"), []byte("dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ghLocal.fetchBaseline(context.Background(), "fl_alpha_000001", "", "", time.Hour); !errors.Is(err, tools.ErrGitHubAPI) {
		t.Fatalf("expected dirty baseline error, got %v", err)
	}
}

func TestLocalFleetSyncBridgeGuardsMatchingEvictionAndCloseRace(t *testing.T) {
	tmp := t.TempDir()
	reg := workspace.NewRegistry()
	now := time.Now().UTC()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_other_host",
		Repo:      "acme/alpha",
		RepoURL:   "https://ghe.example.com/acme/alpha",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      workspace.ModeRead,
		Kind:      workspace.KindBaseline,
		Immutable: true,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	fleets, err := workspace.NewFleetStore(filepath.Join(tmp, "fleets"))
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
				WorkspaceID: "ws_other_host", // mismatched host must NOT match
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var clonedURLs []string
	var cloneMu sync.Mutex
	stubGH := &stubFleetGitHub{
		listRepos: []tools.GitHubRepoSummary{
			{Host: "https://github.com", FullName: "acme/beta", Name: "beta", DefaultBranch: "main"},
			{Host: "https://github.com", FullName: "acme/ignored", Name: "ignored", DefaultBranch: "main"},
		},
		cloneFn: func(ctx context.Context, req tools.GitHubCloneRequest) (workspace.Workspace, error) {
			if err := ctx.Err(); err != nil {
				return workspace.Workspace{}, err
			}
			cloneMu.Lock()
			clonedURLs = append(clonedURLs, req.RepoURL)
			cloneMu.Unlock()
			id := "ws_c_" + filepath.Base(req.RepoURL)
			ws := workspace.Workspace{
				ID:        id,
				Repo:      "acme/" + filepath.Base(req.RepoURL),
				RepoURL:   req.RepoURL,
				Branch:    "main",
				BaseSHA:   "cccccccccccccccccccccccccccccccccccccccc",
				Root:      t.TempDir(),
				Mode:      workspace.ModeRead,
				Kind:      workspace.KindBaseline,
				Immutable: true,
				SyncedAt:  now,
				CreatedAt: now,
				ExpiresAt: now.Add(time.Hour),
			}
			if rErr := reg.Register(ws); rErr != nil {
				return workspace.Workspace{}, rErr
			}
			return ws, nil
		},
	}

	br := newLocalFleetSyncBridge(tmp, fleets, reg, stubGH, nil)
	defer br.Close()

	// Guards: pre-canceled ctx, missing fleet, read-only ceiling, unsafe ref, invalid TTL.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := br.StartSync(canceledCtx, tools.FleetSyncRequest{FleetID: "flt_core"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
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

	// Mismatched-host baseline must NOT be matched.
	if _, ok := br.findBaseline("ws_other_host", workspace.FleetRepo{Repo: "acme/alpha", RepoURL: "https://github.com/acme/alpha"}); ok {
		t.Fatal("findBaseline must reject mismatched host")
	}

	// First sync refreshes org and clones BOTH github.com/acme/alpha and github.com/acme/beta.
	res1, err := br.StartSync(context.Background(), tools.FleetSyncRequest{
		FleetID:     "flt_core",
		RefreshOrg:  true,
		WaitSeconds: 10,
		CallerMax:   workspace.ModeWrite,
	})
	if err != nil {
		t.Fatalf("StartSync #1: %v", err)
	}
	if res1.Status != "completed" || res1.Total != 2 || res1.Succeeded != 2 {
		t.Fatalf("unexpected sync #1 result: %+v", res1)
	}
	latest, ok := br.GetSyncStatus("flt_core", "")
	if !ok || latest.SyncID != res1.SyncID {
		t.Fatalf("unexpected GetSyncStatus: ok=%v latest=%+v", ok, latest)
	}

	// Rate limit enforced when EnforceRate=true within cooldown window.
	if _, err := br.StartSync(context.Background(), tools.FleetSyncRequest{
		FleetID:     "flt_core",
		EnforceRate: true,
		CallerMax:   workspace.ModeWrite,
	}); !errors.Is(err, tools.ErrGitHubQuota) {
		t.Fatalf("expected ErrGitHubQuota when rate limited, got %v", err)
	}

	// Eviction cleans latestByFleet properly.
	br.mu.Lock()
	for i := range maxFleetSyncJobs + 5 {
		fid := fmt.Sprintf("flt_evict_%d", i)
		sid := fmt.Sprintf("sync_evict_%d", i)
		br.evictFinishedLocked()
		br.jobs[sid] = &fleetSyncJob{result: tools.FleetSyncResult{SyncID: sid, FleetID: fid, Status: "completed"}, done: make(chan struct{})}
		br.jobOrder = append(br.jobOrder, sid)
		br.latestByFleet[fid] = sid
	}
	if len(br.jobs) > maxFleetSyncJobs {
		t.Fatalf("expected jobs capped at %d, got %d", maxFleetSyncJobs, len(br.jobs))
	}
	for fid, sid := range br.latestByFleet {
		if _, exists := br.jobs[sid]; !exists {
			t.Fatalf("dangling latestByFleet[%s] -> %s", fid, sid)
		}
	}
	br.mu.Unlock()

	// Concurrent StartSync + Close must not race or panic under -race.
	var wg sync.WaitGroup
	br2 := newLocalFleetSyncBridge(tmp, fleets, reg, stubGH, nil)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = br2.StartSync(context.Background(), tools.FleetSyncRequest{FleetID: "flt_core", WaitSeconds: 0, CallerMax: workspace.ModeWrite})
	}()
	go func() {
		defer wg.Done()
		br2.Close()
	}()
	wg.Wait()

	// RefreshOrg with nil github returns ErrGitHubUnavailable.
	brNoGH := newLocalFleetSyncBridge(tmp, fleets, reg, nil, nil)
	defer brNoGH.Close()
	if _, err := brNoGH.StartSync(context.Background(), tools.FleetSyncRequest{
		FleetID:    "flt_core",
		RefreshOrg: true,
		CallerMax:  workspace.ModeWrite,
	}); !errors.Is(err, tools.ErrGitHubUnavailable) {
		t.Fatalf("expected ErrGitHubUnavailable when RefreshOrg without github, got %v", err)
	}
}
