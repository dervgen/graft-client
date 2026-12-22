//go:build windows

package agent

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func dialLocalPipe(pipePath string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		h, cErr := syscall.CreateFile(p, genericReadWrite, 0, nil, openExisting, fileAttributeNormal, 0)
		if cErr == nil {
			return os.NewFile(uintptr(h), pipePath), nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("open named pipe %s: %w", pipePath, cErr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestLocalIPCWindowsNamedPipeRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TokenFile = filepath.Join(dir, "agent.token")
	cfg.ConsoleURL = "https://console.example.com"
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	gitStore, err := NewGitHostStore(filepath.Join(cfg.DataDir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	api, err := NewLocalAPIServer(cfgPath, "win-pipe-local-bearer-1234", "1.2.0", false, gitStore)
	if err != nil {
		t.Fatal(err)
	}
	pipePath := fmt.Sprintf(`\\.\pipe\graft-agent-test-%d`, time.Now().UnixNano())
	ln, err := ListenLocalSocket(pipePath)
	if err != nil {
		t.Fatalf("ListenLocalSocket: %v", err)
	}
	srv := &http.Server{Handler: api.TrustedSocketHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = ln.Close()
	})

	// Verify current-user SID security descriptor creates cleanly.
	sd, err := currentUserPipeSecurityDescriptor()
	if err != nil || sd == 0 {
		t.Fatalf("currentUserPipeSecurityDescriptor failed: sd=%x err=%v", sd, err)
	}
	_, _, _ = procLocalFree.Call(sd)

	f, err := dialLocalPipe(pipePath)
	if err != nil {
		t.Fatalf("dialLocalPipe: %v", err)
	}
	defer func() { _ = f.Close() }()
	if _, err := fmt.Fprint(f, "GET /local/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	br := bufio.NewReader(f)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200 OK") {
		t.Fatalf("expected 200 OK over Windows Named Pipe, got %q err=%v", statusLine, err)
	}
}
