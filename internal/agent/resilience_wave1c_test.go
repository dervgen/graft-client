package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestSafeGoAndSafeCallRecoverPanicWithoutCrash(t *testing.T) {
	var seenComp, seenFP string
	done := make(chan struct{})
	safeGo("unit_test_worker", nil, func(comp, fp string, _ any) {
		seenComp = comp
		seenFP = fp
		close(done)
	}, func() {
		panic("boom secret=" + "ghp_" + "supersecret" + "1234567890")
	})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("safeGo panic handler was not called")
	}
	if seenComp != "unit_test_worker" || seenFP == "" {
		t.Fatalf("unexpected panic report: comp=%q fp=%q", seenComp, seenFP)
	}
	if strings.Contains(seenFP, "ghp_supersecret") {
		t.Fatalf("crash fingerprint must never leak raw secret: %q", seenFP)
	}
	res := panicCallResult("exec:read_file", seenFP)
	if !res.IsError || res.ErrorCode != protocol.ErrorCode(toolspec.ErrCodeInternalPanic) || res.Failure == nil {
		t.Fatalf("unexpected panicCallResult: %+v", res)
	}
}

func TestDependencyTrackerHealthSyncAndRateLimitCooldown(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	dt := NewDependencyTracker(func() time.Time { return now })
	ht := NewHealthTracker(func() time.Time { return now })
	dt.SetHealthTracker(ht)

	dt.RecordFailure("github:git_1", toolspec.FailureInfo{
		Domain:       toolspec.DomainGitHub,
		ErrorClass:   toolspec.ErrClassRateLimited,
		RetryAfterMS: 60000,
	})
	if limited, rem := dt.IsRateLimited("github:git_1"); !limited || rem < 59*time.Second {
		t.Fatalf("expected active rate limit cooldown, got limited=%v rem=%v", limited, rem)
	}
	codes := ht.Codes()
	found := false
	for _, c := range codes {
		if c == protocol.HealthGitHubDegraded {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected github-degraded in health codes, got %v", codes)
	}

	now = now.Add(65 * time.Second)
	if limited, _ := dt.IsRateLimited("github:git_1"); limited {
		t.Fatalf("expected cooldown expired after 65s")
	}
	dt.RecordSuccess("github:git_1")
	for _, c := range ht.Codes() {
		if c == protocol.HealthGitHubDegraded {
			t.Fatalf("expected github-degraded cleared after recovery, got %v", ht.Codes())
		}
	}
}

func TestGitHubBridgeFailureClassification(t *testing.T) {
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
		case 2:
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", time.Now().Add(90*time.Second).Unix()))
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
		case 3:
			w.Header().Set("X-GitHub-SSO", "required; url=https://github.com/orgs/acme/sso")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource protected by organization SAML enforcement"}`))
		case 4:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"message":"upstream unavailable"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"login":"octocat"}`))
		}
	}))
	defer srv.Close()

	store, err := NewGitHostStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}
	acc, err := store.Add(AddGitAccountInput{
		Provider:  ProviderGitHub,
		Host:      srv.URL,
		Label:     "test-gh",
		Token:     "ghp_" + "mocktoken" + "1234567890",
		IsDefault: true,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	dt := NewDependencyTracker(nil)
	br := newLocalGitHubBridge(t.TempDir(), workspace.NewRegistry(), store)
	br.deps = dt
	rec, err := br.resolveAccount(acc.ID, srv.URL)
	if err != nil {
		t.Fatalf("resolveAccount: %v", err)
	}

	// 401 -> auth_invalid
	mode.Store(1)
	if _, err := br.doAPI(context.Background(), rec, http.MethodGet, "/user", nil, nil); err == nil {
		t.Fatal("expected 401 error")
	} else {
		var ce *ClassifiedHostError
		if !errors.As(err, &ce) || ce.Failure.ErrorClass != toolspec.ErrClassAuthInvalid || !errors.Is(err, tools.ErrGitHubAPI) {
			t.Fatalf("unexpected 401 classification: %#v", err)
		}
	}

	// 403 SSO -> permission_denied with SAML/SSO hint
	mode.Store(3)
	if _, err := br.doAPI(context.Background(), rec, http.MethodGet, "/user", nil, nil); err == nil {
		t.Fatal("expected 403 SSO error")
	} else {
		var ce *ClassifiedHostError
		if !errors.As(err, &ce) || ce.Failure.ErrorClass != toolspec.ErrClassPermissionDenied || !strings.Contains(strings.ToLower(ce.Failure.Hint), "sso") {
			t.Fatalf("unexpected 403 SSO classification: %#v", err)
		}
	}

	// 403 rate limit -> rate_limited + cooldown short-circuit
	mode.Store(2)
	if _, err := br.doAPI(context.Background(), rec, http.MethodGet, "/user", nil, nil); err == nil {
		t.Fatal("expected 403 rate-limit error")
	} else {
		var ce *ClassifiedHostError
		if !errors.As(err, &ce) || ce.Failure.ErrorClass != toolspec.ErrClassRateLimited {
			t.Fatalf("unexpected rate-limit classification: %#v", err)
		}
	}
	// Next call short-circuits locally during cooldown.
	if status, err := br.doAPI(context.Background(), rec, http.MethodGet, "/user", nil, nil); status != http.StatusTooManyRequests || err == nil {
		t.Fatalf("expected local cooldown 429, got status=%d err=%v", status, err)
	}
}

func TestPluginSupervisorCrashLoopAndAuthFailed(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	dt := NewDependencyTracker(func() time.Time { return now })
	host := NewPluginHost(nil)
	sup := NewPluginSupervisor(host, dt, nil)
	sup.now = func() time.Time { return now }

	sup.mu.Lock()
	sup.entries["plg1"] = &pluginSuperEntry{
		cfg:    PluginConfig{Enabled: true, Command: "missing-binary-rfc0019"},
		status: PluginRuntimeStatus{ID: "plg1", State: "running"},
	}
	sup.mu.Unlock()

	for i := range pluginCrashLoopMax {
		sup.ReportFailure(context.Background(), "plg1", fmt.Errorf("exit status %d", i+1))
	}
	st := sup.Statuses()
	if len(st) != 1 || st[0].State != "crash_loop" {
		t.Fatalf("expected crash_loop after %d crashes, got %+v", pluginCrashLoopMax, st)
	}
	if got := dt.Snapshot()["plugin:plg1"].Status; got != "crash_loop" {
		t.Fatalf("expected dep plugin:plg1=crash_loop, got %q", got)
	}

	// auth_failed stops retries immediately without bumping crash_loop.
	sup.mu.Lock()
	sup.entries["plg2"] = &pluginSuperEntry{
		cfg:    PluginConfig{Enabled: true, Transport: TransportStreamableHTTP},
		status: PluginRuntimeStatus{ID: "plg2", State: "running"},
	}
	sup.mu.Unlock()
	sup.ReportFailure(context.Background(), "plg2", errors.New("HTTP 401 unauthorized"))
	if got := dt.Snapshot()["plugin:plg2"].Status; got != "auth_failed" {
		t.Fatalf("expected dep plugin:plg2=auth_failed, got %q", got)
	}
}

func TestRunnerDiagProbeRoundTripAndPanicIsolation(t *testing.T) {
	diagCh := make(chan protocol.DiagProbeResult, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: {\"probe_id\":\"prb_test1234\"}\n\n", protocol.EventDiagProbe)
			fl.Flush()
			<-r.Context().Done()
		case "/api/v1/agent/diag/prb_test1234":
			var res protocol.DiagProbeResult
			if err := json.NewDecoder(r.Body).Decode(&res); err == nil {
				diagCh <- res
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/v1/agent/heartbeat":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	exec := &panicOnceExecutor{}
	r, err := NewRunner(Config{ConsoleURL: srv.URL, AgentID: "agt_1", MaxMode: "exec"}, "gagt1_"+"testtoken"+"1234567890", "1.3.0", exec, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	r.Dependencies().RecordFailure("github", toolspec.FailureInfo{Domain: "github", ErrorClass: toolspec.ErrClassAuthInvalid})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { _ = r.Run(ctx) }()

	select {
	case res := <-diagCh:
		if res.ProbeID != "prb_test1234" || res.Dependencies["github"].Status != "auth_failed" {
			t.Fatalf("unexpected diag_probe result: %+v", res)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for diag_probe POST")
	}
}

type panicOnceExecutor struct{}

func (p *panicOnceExecutor) Execute(_ context.Context, _ protocol.CallRequest, _ func(string, string)) protocol.CallResult {
	panic("simulated tool panic")
}

func (p *panicOnceExecutor) SandboxTier() protocol.SandboxTier {
	return protocol.SandboxUnsandboxedTrusted
}
func (p *panicOnceExecutor) Workspaces() []protocol.WorkspaceBrief { return nil }
func (p *panicOnceExecutor) RunningTaskIDs() []string              { return nil }
