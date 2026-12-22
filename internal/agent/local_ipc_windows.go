//go:build windows

package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	pipeAccessDuplex    = 0x00000003
	pipeTypeByte        = 0x00000000
	pipeReadModeByte    = 0x00000000
	pipeWait            = 0x00000000
	pipeRejectRemote    = 0x00000008
	pipeUnlimitedInst   = 255
	sddlRevision1       = 1
	errorPipeConnected  = 535
	fileAttributeNormal = 0x80
	genericReadWrite    = syscall.GENERIC_READ | syscall.GENERIC_WRITE
	openExisting        = syscall.OPEN_EXISTING
)

var (
	modKernel32                                        = syscall.NewLazyDLL("kernel32.dll")
	modAdvapi32                                        = syscall.NewLazyDLL("advapi32.dll")
	procCreateNamedPipeW                               = modKernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe                               = modKernel32.NewProc("ConnectNamedPipe")
	procConvertStringSecurityDescriptorToSecurityDescW = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procLocalFree                                      = modKernel32.NewProc("LocalFree")
)

func currentUserPipeSecurityDescriptor() (uintptr, error) {
	var token syscall.Token
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	if err := syscall.OpenProcessToken(proc, syscall.TOKEN_QUERY, &token); err != nil {
		return 0, err
	}
	defer func() { _ = token.Close() }()
	tu, err := token.GetTokenUser()
	if err != nil {
		return 0, err
	}
	sidStr, err := tu.User.Sid.String()
	if err != nil {
		return 0, err
	}
	sddl := fmt.Sprintf("D:P(A;;GA;;;%s)", sidStr)
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, err
	}
	var sd uintptr
	r1, _, callErr := procConvertStringSecurityDescriptorToSecurityDescW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 {
		return 0, callErr
	}
	return sd, nil
}

type pipeAddr string

func (p pipeAddr) Network() string { return "pipe" }
func (p pipeAddr) String() string  { return string(p) }

type pipeFileConn struct {
	*os.File
	addr pipeAddr
}

func (c *pipeFileConn) LocalAddr() net.Addr                { return c.addr }
func (c *pipeFileConn) RemoteAddr() net.Addr               { return c.addr }
func (c *pipeFileConn) SetDeadline(t time.Time) error      { return c.File.SetDeadline(t) }
func (c *pipeFileConn) SetReadDeadline(t time.Time) error  { return c.File.SetReadDeadline(t) }
func (c *pipeFileConn) SetWriteDeadline(t time.Time) error { return c.File.SetWriteDeadline(t) }

type winPipeListener struct {
	path   string
	closed atomic.Bool
}

func (l *winPipeListener) Addr() net.Addr { return pipeAddr(l.path) }

func (l *winPipeListener) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	// Wake any blocking ConnectNamedPipe call with a transient local open.
	if p, err := syscall.UTF16PtrFromString(l.path); err == nil {
		if h, cErr := syscall.CreateFile(p, genericReadWrite, 0, nil, openExisting, fileAttributeNormal, 0); cErr == nil {
			_ = syscall.CloseHandle(h)
		}
	}
	return nil
}

func (l *winPipeListener) Accept() (net.Conn, error) {
	for {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		sd, err := currentUserPipeSecurityDescriptor()
		if err != nil {
			return nil, err
		}
		sa := syscall.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
			SecurityDescriptor: sd,
			InheritHandle:      0,
		}
		p, err := syscall.UTF16PtrFromString(l.path)
		if err != nil {
			_, _, _ = procLocalFree.Call(sd)
			return nil, err
		}
		h, _, callErr := procCreateNamedPipeW.Call(
			uintptr(unsafe.Pointer(p)),
			pipeAccessDuplex,
			pipeTypeByte|pipeReadModeByte|pipeWait|pipeRejectRemote,
			pipeUnlimitedInst,
			64*1024,
			64*1024,
			0,
			uintptr(unsafe.Pointer(&sa)),
		)
		_, _, _ = procLocalFree.Call(sd)
		handle := syscall.Handle(h)
		if handle == syscall.InvalidHandle {
			return nil, callErr
		}
		r1, _, connErr := procConnectNamedPipe.Call(uintptr(handle), 0)
		if r1 == 0 && !errors.Is(connErr, syscall.Errno(errorPipeConnected)) {
			_ = syscall.CloseHandle(handle)
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			continue
		}
		if l.closed.Load() {
			_ = syscall.CloseHandle(handle)
			return nil, net.ErrClosed
		}
		f := os.NewFile(uintptr(handle), l.path)
		return &pipeFileConn{File: f, addr: pipeAddr(l.path)}, nil
	}
}

// ListenLocalSocket creates a Windows Named Pipe restricted strictly to the current user SID
// with remote client connections rejected.
func ListenLocalSocket(pipePath string) (net.Listener, error) {
	if pipePath == "" {
		return nil, errors.New("agent: empty Windows named pipe path")
	}
	return &winPipeListener{path: pipePath}, nil
}
