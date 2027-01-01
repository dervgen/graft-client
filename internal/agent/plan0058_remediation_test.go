package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestGitHubAndGitLab4xxNonDegradingAndLowRateLimit_NEG05802_NEG05806(t *testing.T) {
	statusToReturn := http.StatusUnprocessableEntity
	remainHeader := "28"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", remainHeader)
		w.Header().Set("RateLimit-Remaining", remainHeader)
		w.WriteHeader(statusToReturn)
		_, _ = w.Write([]byte(`{"message":"validation failed"}`))
	}))
	defer srv.Close()

	deps := NewDependencyTracker(nil)
	defer deps.Stop()
	ht := NewHealthTracker(nil)
	deps.SetHealthTracker(ht)

	storeDir := t.TempDir()
	store, err := NewGitHostStore(storeDir)
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	accSummary, err := store.Add(AddGitAccountInput{
		Provider: ProviderGitHub,
		Host:     srv.URL,
		Label:    "gh-test",
		Token:    "ghp_testtoken1234567890",
	})
	if err != nil {
		t.Fatalf("store.Add github: %v", err)
	}
	store.RecordHostStatus(accSummary.ID, "verified", "")
	findSummary := func(id string) (GitAccountSummary, bool) {
		for _, item := range store.List() {
			if item.ID == id {
				return item, true
			}
		}
		return GitAccountSummary{}, false
	}

	gh := &localGitHubBridge{
		store:      store,
		deps:       deps,
		now:        func() time.Time { return time.Now().UTC() },
		safeClient: srv.Client(),
		loopClient: srv.Client(),
	}
	accRec := gitAccountRecord{Summary: accSummary, Token: "ghp_testtoken1234567890"}
	gh.recordDepSuccess(accRec)

	// NEG-058-02: HTTP 400, 409, 422 must NOT degrade github dependency or mark PAT status as error.
	for _, st := range []int{http.StatusBadRequest, http.StatusConflict, http.StatusUnprocessableEntity} {
		statusToReturn = st
		gotCode, apiErr := gh.doAPI(context.Background(), accRec, http.MethodPost, "/repos/o/r/pulls", map[string]any{}, nil)
		if gotCode != st || apiErr == nil {
			t.Fatalf("HTTP %d expected error, got (%d, %v)", st, gotCode, apiErr)
		}
		snap := deps.Snapshot()
		if snap[toolspec.DomainGitHub].Status != "ok" {
			t.Fatalf("HTTP %d degraded github dependency: %+v", st, snap[toolspec.DomainGitHub])
		}
		for _, c := range ht.Codes() {
			if c == protocol.HealthGitHubDegraded {
				t.Fatalf("HTTP %d must not activate github-degraded health code", st)
			}
		}
		if cur, ok := findSummary(accSummary.ID); !ok || cur.Status != "verified" {
			t.Fatalf("HTTP %d polluted credential status: %+v", st, cur)
		}
	}

	// NEG-058-06: 2xx with low X-RateLimit-Remaining (<= 5) keeps status=ok and exposes remaining quota.
	statusToReturn = http.StatusOK
	remainHeader = "3"
	if gotCode, apiErr := gh.doAPI(context.Background(), accRec, http.MethodGet, "/user", nil, nil); gotCode != http.StatusOK || apiErr != nil {
		t.Fatalf("200 low-quota failed: (%d, %v)", gotCode, apiErr)
	}
	snap := deps.Snapshot()
	if snap[toolspec.DomainGitHub].Status != "ok" || snap[toolspec.DomainGitHub].RateLimitRemain == nil || *snap[toolspec.DomainGitHub].RateLimitRemain != 3 {
		t.Fatalf("expected status=ok and rate_limit_remain=3, got %+v", snap[toolspec.DomainGitHub])
	}
	if cur, ok := findSummary(accSummary.ID); !ok || cur.Status != "verified" {
		t.Fatalf("low-quota 200 must keep credential verified, got %+v", cur)
	}

	// Outage status (HTTP 503) MUST degrade github dependency.
	statusToReturn = http.StatusServiceUnavailable
	remainHeader = "100"
	if _, apiErr := gh.doAPI(context.Background(), accRec, http.MethodGet, "/user", nil, nil); apiErr == nil {
		t.Fatal("expected error for HTTP 503")
	}
	snap = deps.Snapshot()
	if snap[toolspec.DomainGitHub].Status == "ok" {
		t.Fatalf("HTTP 503 must degrade github dependency, got %+v", snap[toolspec.DomainGitHub])
	}
}

func TestExternalDiskPressureWordingAndAuditDBBytes_NEG05803_NEG05804(t *testing.T) {
	// NEG-058-03: small sandbox (< 512 MiB) + 0 reclaimed + disk < 10 GiB -> external host disk pressure wording.
	msg := formatDiskSoftLowWarningWithUsage(9<<30, 30*time.Minute, 182<<20, 0)
	if !strings.Contains(msg, "external host disk pressure") || !strings.Contains(msg, "clean non-graft host files/Docker caches") {
		t.Fatalf("expected external host disk pressure message, got %q", msg)
	}
	msgLarge := formatDiskSoftLowWarningWithUsage(9<<30, 30*time.Minute, 2<<30, 0)
	if !strings.Contains(msgLarge, "sandbox free disk") {
		t.Fatalf("expected sandbox free disk message when sandbox >= 512 MiB, got %q", msgLarge)
	}

	// NEG-058-04: MeasureAuditDBBytes sums db + wal + shm and syncAuditDBSizeHealth warns at >= 96 MiB.
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "agent.db")
	if err := os.WriteFile(dbPath, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath+"-wal", make([]byte, 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := MeasureAuditDBBytes(dbPath); got != 6144 {
		t.Fatalf("MeasureAuditDBBytes() = %d, want 6144", got)
	}
	r := &Runner{healthTracker: NewHealthTracker(nil)}
	r.syncAuditDBSizeHealth(protocol.DefaultAuditDBWarnBytes)
	foundWarn := false
	for _, item := range r.healthTracker.Snapshot() {
		if item.Code == protocol.HealthAuditDBLarge {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected %q health warning at >= 96 MiB", protocol.HealthAuditDBLarge)
	}
	r.syncAuditDBSizeHealth(10 << 20)
	for _, item := range r.healthTracker.Snapshot() {
		if item.Code == protocol.HealthAuditDBLarge {
			t.Fatalf("expected %q health warning cleared below threshold", protocol.HealthAuditDBLarge)
		}
	}
}

func TestExpiredUnpinnedBaselineAutoGC_NEG05807(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	dataDir := t.TempDir()
	reg := workspace.NewRegistry()

	unreferencedRoot := filepath.Join(dataDir, "workspaces", "ws_base_unref")
	referencedRoot := filepath.Join(dataDir, "workspaces", "ws_base_ref")
	childRoot := filepath.Join(dataDir, "workspaces", "ws_child_active")
	for _, p := range []string{unreferencedRoot, referencedRoot, childRoot} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	if err := reg.Register(workspace.Workspace{
		ID:        "ws_base_unref",
		Kind:      workspace.KindBaseline,
		Mode:      workspace.ModeRead,
		Immutable: true,
		Pinned:    false,
		Repo:      "dervgen/sample",
		Root:      unreferencedRoot,
		CreatedAt: now.Add(-72 * time.Hour),
		ExpiresAt: now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_base_ref",
		Kind:      workspace.KindBaseline,
		Mode:      workspace.ModeRead,
		Immutable: true,
		Pinned:    false,
		Repo:      "dervgen/sample",
		Root:      referencedRoot,
		CreatedAt: now.Add(-72 * time.Hour),
		ExpiresAt: now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_child_active",
		Kind:      workspace.KindSession,
		Mode:      workspace.ModeWrite,
		ParentID:  "ws_base_ref",
		Repo:      "dervgen/sample",
		Root:      childRoot,
		CreatedAt: now.Add(-1 * time.Hour),
		ExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	sm := NewSandboxManager(dataDir, reg, nil, nil, StorageCapabilities{}, ResourceConfig{}, nil)
	sm.now = func() time.Time { return now }

	resAny, err := sm.Cleanup(context.Background(), tools.SandboxCleanupRequest{Scope: "auto"})
	if err != nil {
		t.Fatalf("Cleanup(auto): %v", err)
	}
	res := resAny.(SandboxCleanupResult)

	// Unreferenced expired baseline MUST be removed and directory deleted.
	removedUnref := false
	for _, id := range res.RemovedWorkspaces {
		if id == "ws_base_unref" {
			removedUnref = true
		}
	}
	if !removedUnref {
		t.Fatalf("expected unreferenced expired baseline ws_base_unref to be removed, got removed=%v skipped=%+v", res.RemovedWorkspaces, res.Skipped)
	}
	if _, statErr := os.Stat(unreferencedRoot); !os.IsNotExist(statErr) {
		t.Fatalf("expected unreferenced baseline dir removed, stat err=%v", statErr)
	}

	// Referenced expired baseline MUST be reported explicitly in skipped (never silently invisible).
	skippedRef := false
	for _, sk := range res.Skipped {
		if sk.ID == "ws_base_ref" && strings.Contains(sk.Reason, "referenced") {
			skippedRef = true
		}
	}
	if !skippedRef {
		t.Fatalf("expected referenced expired baseline ws_base_ref in skipped, got %+v", res.Skipped)
	}

	// After removing the active child, another auto sweep must reclaim ws_base_ref and reach workspaces_expired == 0.
	_, _ = reg.DeleteIfUnreferenced("ws_child_active", now, true)
	res2Any, err := sm.Cleanup(context.Background(), tools.SandboxCleanupRequest{Scope: "auto"})
	if err != nil {
		t.Fatalf("second Cleanup(auto): %v", err)
	}
	res2 := res2Any.(SandboxCleanupResult)
	if len(res2.RemovedWorkspaces) != 1 || res2.RemovedWorkspaces[0] != "ws_base_ref" {
		t.Fatalf("expected ws_base_ref reclaimed once child removed, got %+v", res2)
	}
	stAny, err := sm.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	st := stAny.(SandboxStatusResult)
	if st.WorkspacesExpired != 0 {
		t.Fatalf("expected WorkspacesExpired == 0 after reclaiming expired unpinned baselines, got %d", st.WorkspacesExpired)
	}
}

func TestSweepExpiredBaselinesNeverDeletesExternalUserRepo_P0Safety(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	dataDir := t.TempDir()
	externalRepoDir := t.TempDir()
	sentinel := filepath.Join(externalRepoDir, "important.txt")
	if err := os.WriteFile(sentinel, []byte("do not delete user repo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := workspace.NewRegistry()
	if err := reg.Register(workspace.Workspace{
		ID:        "ws_ext_base",
		Kind:      workspace.KindBaseline,
		Mode:      workspace.ModeRead,
		Immutable: true,
		Pinned:    false,
		Repo:      "user/external-repo",
		Root:      externalRepoDir,
		CreatedAt: now.Add(-72 * time.Hour),
		ExpiresAt: now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	sm := NewSandboxManager(dataDir, reg, nil, nil, StorageCapabilities{}, ResourceConfig{}, nil)
	sm.now = func() time.Time { return now }

	resAny, err := sm.Cleanup(context.Background(), tools.SandboxCleanupRequest{Scope: "expired"})
	if err != nil {
		t.Fatalf("Cleanup(expired): %v", err)
	}
	res := resAny.(SandboxCleanupResult)
	if len(res.RemovedWorkspaces) != 1 || res.RemovedWorkspaces[0] != "ws_ext_base" {
		t.Fatalf("expected external baseline unregistered from registry, got %+v", res)
	}
	if res.ReclaimedBytes != 0 {
		t.Fatalf("expected 0 reclaimed bytes for external repo, got %d", res.ReclaimedBytes)
	}
	if got, readErr := os.ReadFile(sentinel); readErr != nil || string(got) != "do not delete user repo\n" {
		t.Fatalf("P0 SAFETY VIOLATION: external user repo file was modified or deleted: err=%v data=%q", readErr, string(got))
	}
}

func TestRunnerSyncDiskHealthSamplePreservesExternalPressureAndDisconnectCause(t *testing.T) {
	r := &Runner{
		healthTracker: NewHealthTracker(nil),
	}
	r.SetGraftStorageUsageProvider(func() (int64, int64) {
		return 128 << 20, 0
	})
	r.syncDiskHealthSample(4<<30, ResourceConfig{})
	foundExternal := false
	for _, item := range r.healthTracker.Snapshot() {
		if item.Code == healthCodeDiskSoftLow && strings.Contains(item.Message, "external host disk pressure") {
			foundExternal = true
		}
	}
	if !foundExternal {
		t.Fatalf("expected syncDiskHealthSample to preserve external host disk pressure wording, got %+v", r.healthTracker.Snapshot())
	}

	r.setDisconnectCause("watchdog_timeout")
	if got := r.getDisconnectCause(); got != "watchdog_timeout" {
		t.Fatalf("expected disconnect cause watchdog_timeout, got %q", got)
	}

	if msg := FormatErrorWithBundleGuidance(os.ErrPermission); msg == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestGitLab4xxNonDegradingVs503Degrading_NEG05802(t *testing.T) {
	var statusCode int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(`{"message":"validation failed"}`))
	}))
	defer srv.Close()

	storeDir := t.TempDir()
	store, err := NewGitHostStore(storeDir)
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	accSummary, err := store.Add(AddGitAccountInput{
		Host:     srv.URL,
		Provider: "gitlab",
		Label:    "test-gl",
		Token:    "glpat-test-token",
	})
	if err != nil {
		t.Fatalf("store.Add: %v", err)
	}
	store.RecordHostStatus(accSummary.ID, "verified", "")

	deps := NewDependencyTracker(nil)
	bridge := &localGitLabBridge{
		store:      store,
		deps:       deps,
		safeClient: srv.Client(),
		loopClient: srv.Client(),
		now:        time.Now,
	}
	acc, err := bridge.resolveAccount(accSummary.ID, "")
	if err != nil {
		t.Fatalf("resolveAccount: %v", err)
	}

	statusCode = http.StatusUnprocessableEntity
	if _, err := bridge.doAPI(context.Background(), acc, http.MethodPost, "/projects/1/merge_requests", map[string]string{"title": "dup"}, nil); err == nil {
		t.Fatal("expected error on GitLab HTTP 422")
	}
	if snap := deps.Snapshot(); len(snap) != 0 {
		t.Fatalf("NEG-058-02: GitLab HTTP 422 must not degrade DependencyTracker, got %+v", snap)
	}
	for _, item := range store.List() {
		if item.ID == accSummary.ID && item.Status != "verified" {
			t.Fatalf("NEG-058-02: GitLab HTTP 422 must not corrupt credential status, got %q", item.Status)
		}
	}

	statusCode = http.StatusServiceUnavailable
	if _, err := bridge.doAPI(context.Background(), acc, http.MethodGet, "/projects/1/merge_requests", nil, nil); err == nil {
		t.Fatal("expected error on GitLab HTTP 503")
	}
	snap := deps.Snapshot()
	if snap[toolspec.DomainGitLab].Status == "" || snap[toolspec.DomainGitLab].Status == "ok" {
		t.Fatalf("NEG-058-02: GitLab HTTP 503 MUST degrade DependencyTracker, got %+v", snap)
	}
}
