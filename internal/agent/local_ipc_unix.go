//go:build darwin || freebsd

package agent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	solLocal      = 0
	localPeerCred = 1
	xucredMinSize = 8
)

type darwinPeerCredListener struct {
	net.Listener
	myUID uint32
}

func (l *darwinPeerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		raw, err := uc.SyscallConn()
		if err != nil {
			_ = conn.Close()
			continue
		}
		var peerUID uint32
		var credErr error
		if cErr := raw.Control(func(fd uintptr) {
			var buf [128]byte
			olen := uint32(len(buf))
			_, _, errno := syscall.Syscall6(
				syscall.SYS_GETSOCKOPT,
				fd,
				solLocal,
				localPeerCred,
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(unsafe.Pointer(&olen)),
				0,
			)
			if errno != 0 {
				credErr = errno
				return
			}
			if olen < xucredMinSize {
				credErr = errors.New("short xucred")
				return
			}
			ver := binary.LittleEndian.Uint32(buf[0:4])
			if ver != 0 {
				credErr = fmt.Errorf("unexpected xucred version %d", ver)
				return
			}
			peerUID = binary.LittleEndian.Uint32(buf[4:8])
		}); cErr != nil || credErr != nil || peerUID != l.myUID {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

func verifySocketDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	dinfo, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if dinfo.Mode()&os.ModeSymlink != 0 || !dinfo.IsDir() {
		return fmt.Errorf("agent: refusing symlink or non-directory socket parent %q", dir)
	}
	if st, ok := dinfo.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("agent: socket directory %q is not owned by current user", dir)
	}
	if dinfo.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("agent: socket directory %q must be 0700: %w", dir, err)
		}
	}
	return nil
}

// ListenLocalSocket creates a 0600 Unix domain socket inside a 0700 directory
// owned by the current user and enforces LOCAL_PEERCRED UID equality.
func ListenLocalSocket(sockPath string) (net.Listener, error) {
	if strings.TrimSpace(sockPath) == "" {
		return nil, errors.New("agent: empty local socket path")
	}
	dir := filepath.Dir(sockPath)
	if err := verifySocketDir(dir); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("agent: refusing symlink at socket path %q", sockPath)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("agent: existing non-socket file at %q", sockPath)
		}
		if probe, dErr := net.DialTimeout("unix", sockPath, 150*time.Millisecond); dErr == nil {
			_ = probe.Close()
			return nil, fmt.Errorf("agent: refusing to replace live unix socket %q", sockPath)
		}
		if rmErr := os.Remove(sockPath); rmErr != nil {
			return nil, rmErr
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &darwinPeerCredListener{Listener: ln, myUID: uint32(os.Geteuid())}, nil
}
