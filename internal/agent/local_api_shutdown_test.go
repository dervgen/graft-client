package agent

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestLocalAPIShutdownEndpoint(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	gitStore, err := NewGitHostStore(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	tok := "local-ephemeral-token-0123456789"
	api, err := NewLocalAPIServer(cfgPath, tok, "1.0.0-test", false, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	var called atomic.Bool
	done := make(chan struct{}, 1)
	api.SetShutdownHandler(func() {
		called.Store(true)
		select {
		case done <- struct{}{}:
		default:
		}
	})
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	// Unauthenticated shutdown must fail closed without invoking callback.
	if st, _ := localReq(t, http.MethodPost, srv.URL+"/local/v1/shutdown", "bad-token", nil); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated shutdown, got %d", st)
	}
	if called.Load() {
		t.Fatal("shutdown handler must not run on unauthorized request")
	}

	// Authenticated shutdown returns 200 OK and triggers callback asynchronously.
	if st, _ := localReq(t, http.MethodPost, srv.URL+"/local/v1/shutdown", tok, nil); st != http.StatusOK {
		t.Fatalf("expected 200 for shutdown, got %d", st)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for shutdown handler")
	}
}
