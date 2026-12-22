//go:build windows

package agent

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func dialTestPipe(pipePath string) (net.Conn, error) {
	p, err := syscall.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, genericReadWrite, 0, nil, openExisting, fileFlagOverlapped, 0)
	if err != nil {
		return nil, err
	}
	c, err := newPipeOverlappedConn(h, pipeAddr(pipePath))
	if err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	return c, nil
}

func TestWindowsNamedPipeFirstInstanceDeadlineAndCloseRace(t *testing.T) {
	if _, err := ListenLocalSocket(`C:\not-a-pipe`); err == nil {
		t.Fatal("expected non-pipe path rejected")
	}
	pipePath := fmt.Sprintf(`\\.\pipe\graft-agent-w1c-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := ListenLocalSocket(pipePath)
	if err != nil {
		t.Fatalf("ListenLocalSocket first: %v", err)
	}
	defer func() { _ = ln.Close() }()

	// Second listener on the same pipe name must fail fast due to FILE_FLAG_FIRST_PIPE_INSTANCE.
	if ln2, err := ListenLocalSocket(pipePath); err == nil {
		_ = ln2.Close()
		t.Fatal("expected second listener on same pipe name to fail")
	}

	connCh := make(chan net.Conn, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr == nil {
			connCh <- c
		}
	}()
	client, err := dialTestPipe(pipePath)
	if err != nil {
		t.Fatalf("dialTestPipe: %v", err)
	}
	defer func() { _ = client.Close() }()

	var srv net.Conn
	select {
	case srv = <-connCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for pipe accept")
	}

	// SetReadDeadline in the past while Read is blocked must wake promptly with timeout.
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, rErr := srv.Read(buf)
		readDone <- rErr
	}()
	time.Sleep(50 * time.Millisecond)
	_ = srv.SetReadDeadline(time.Now().Add(-time.Second))
	select {
	case rErr := <-readDone:
		if rErr == nil {
			t.Fatal("expected error when deadline expired on blocked Read")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SetReadDeadline failed to wake blocked pipe Read")
	}

	// Concurrent Read and Close must never deadlock.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = srv.SetReadDeadline(time.Time{})
		buf := make([]byte, 16)
		_, _ = srv.Read(buf)
	}()
	time.Sleep(20 * time.Millisecond)
	closeDone := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("pipe Close deadlocked with concurrent Read")
	}
	wg.Wait()
}
