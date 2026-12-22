//go:build windows

package agent

import (
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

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
		t.Fatalf("DialLocalSocket: %v", err)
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
