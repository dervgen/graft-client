//go:build windows

package agent

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	pipeAccessDuplex          = 0x00000003
	fileFlagOverlapped        = 0x40000000
	fileFlagFirstPipeInstance = 0x00080000
	pipeTypeByte              = 0x00000000
	pipeReadModeByte          = 0x00000000
	pipeWait                  = 0x00000000
	pipeRejectRemote          = 0x00000008
	pipeUnlimitedInst         = 255
	sddlRevision1             = 1
	errorPipeConnected        = 535
	errorIOPending            = 997
	errorBrokenPipe           = 109
	errorNoData               = 232
	errorOperationAbort       = 995
	waitTimeout               = 258
	waitObject0               = 0
	waitInfinite              = 0xFFFFFFFF
	fileAttributeNormal       = 0x80
	genericReadWrite          = syscall.GENERIC_READ | syscall.GENERIC_WRITE
	openExisting              = syscall.OPEN_EXISTING
)

var (
	modKernel32                                        = syscall.NewLazyDLL("kernel32.dll")
	modAdvapi32                                        = syscall.NewLazyDLL("advapi32.dll")
	procCreateNamedPipeW                               = modKernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe                               = modKernel32.NewProc("ConnectNamedPipe")
	procConvertStringSecurityDescriptorToSecurityDescW = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procLocalFree                                      = modKernel32.NewProc("LocalFree")
	procCreateEventW                                   = modKernel32.NewProc("CreateEventW")
	procResetEvent                                     = modKernel32.NewProc("ResetEvent")
	procGetOverlappedResult                            = modKernel32.NewProc("GetOverlappedResult")
	procCancelIoEx                                     = modKernel32.NewProc("CancelIoEx")
	procDisconnectNamedPipe                            = modKernel32.NewProc("DisconnectNamedPipe")
)

func createManualResetEvent() (syscall.Handle, error) {
	r1, _, callErr := procCreateEventW.Call(0, 1, 0, 0)
	if r1 == 0 {
		return 0, callErr
	}
	return syscall.Handle(r1), nil
}

func waitOverlapped(h syscall.Handle, ol *syscall.Overlapped, deadline time.Time) (uint32, error) {
	timeoutMS := uint32(waitInfinite)
	if !deadline.IsZero() {
		rem := time.Until(deadline)
		if rem <= 0 {
			_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(ol)))
			var n uint32
			_, _, _ = procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(ol)), uintptr(unsafe.Pointer(&n)), 1)
			return 0, os.ErrDeadlineExceeded
		}
		ms := rem.Milliseconds()
		if ms == 0 {
			ms = 1
		}
		if ms > 0xFFFFFFFE {
			ms = 0xFFFFFFFE
		}
		timeoutMS = uint32(ms)
	}
	ev, waitErr := syscall.WaitForSingleObject(ol.HEvent, timeoutMS)
	if ev == waitTimeout {
		_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(ol)))
		var n uint32
		_, _, _ = procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(ol)), uintptr(unsafe.Pointer(&n)), 1)
		return 0, os.ErrDeadlineExceeded
	}
	if ev != waitObject0 {
		_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(ol)))
		var n uint32
		_, _, _ = procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(ol)), uintptr(unsafe.Pointer(&n)), 1)
		return 0, waitErr
	}
	var transferred uint32
	r1, _, resErr := procGetOverlappedResult.Call(uintptr(h), uintptr(unsafe.Pointer(ol)), uintptr(unsafe.Pointer(&transferred)), 0)
	if r1 == 0 {
		return transferred, resErr
	}
	return transferred, nil
}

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

// pipeOverlappedConn wraps a FILE_FLAG_OVERLAPPED Windows Named Pipe handle with
// independent Read/Write synchronization so full-duplex net/http handlers never deadlock.
type pipeOverlappedConn struct {
	h      syscall.Handle
	addr   pipeAddr
	closed atomic.Bool

	readMu        sync.Mutex
	readEv        syscall.Handle
	readDL        atomic.Int64 // UnixNano; 0 means none
	writeMu       sync.Mutex
	writeEv       syscall.Handle
	writeDL       atomic.Int64 // UnixNano; 0 means none
	olMu          sync.Mutex
	activeReadOL  *syscall.Overlapped
	activeWriteOL *syscall.Overlapped
	closeOnce     sync.Once
}

func newPipeOverlappedConn(h syscall.Handle, addr pipeAddr) (*pipeOverlappedConn, error) {
	rEv, err := createManualResetEvent()
	if err != nil {
		return nil, err
	}
	wEv, err := createManualResetEvent()
	if err != nil {
		_ = syscall.CloseHandle(rEv)
		return nil, err
	}
	return &pipeOverlappedConn{h: h, addr: addr, readEv: rEv, writeEv: wEv}, nil
}

func (c *pipeOverlappedConn) LocalAddr() net.Addr  { return c.addr }
func (c *pipeOverlappedConn) RemoteAddr() net.Addr { return c.addr }

func (c *pipeOverlappedConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *pipeOverlappedConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDL.Store(0)
	} else {
		c.readDL.Store(t.UnixNano())
	}
	c.olMu.Lock()
	ol := c.activeReadOL
	if ol != nil && !c.closed.Load() && !t.IsZero() && time.Until(t) <= 0 {
		_, _, _ = procCancelIoEx.Call(uintptr(c.h), uintptr(unsafe.Pointer(ol)))
	}
	c.olMu.Unlock()
	return nil
}

func (c *pipeOverlappedConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDL.Store(0)
	} else {
		c.writeDL.Store(t.UnixNano())
	}
	c.olMu.Lock()
	ol := c.activeWriteOL
	if ol != nil && !c.closed.Load() && !t.IsZero() && time.Until(t) <= 0 {
		_, _, _ = procCancelIoEx.Call(uintptr(c.h), uintptr(unsafe.Pointer(ol)))
	}
	c.olMu.Unlock()
	return nil
}

func loadDeadline(v *atomic.Int64) time.Time {
	ns := v.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (c *pipeOverlappedConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.closed.Load() {
		return 0, io.EOF
	}
	_, _, _ = procResetEvent.Call(uintptr(c.readEv))
	ol := syscall.Overlapped{HEvent: c.readEv}
	c.olMu.Lock()
	c.activeReadOL = &ol
	c.olMu.Unlock()
	defer func() {
		c.olMu.Lock()
		c.activeReadOL = nil
		c.olMu.Unlock()
	}()
	var done uint32
	err := syscall.ReadFile(c.h, p, &done, &ol)
	if err == nil {
		return int(done), nil
	}
	if errors.Is(err, syscall.Errno(errorIOPending)) {
		n, wErr := waitOverlapped(c.h, &ol, loadDeadline(&c.readDL))
		if wErr != nil {
			if !c.closed.Load() {
				if dl := loadDeadline(&c.readDL); !dl.IsZero() && !time.Now().Before(dl) {
					return int(n), os.ErrDeadlineExceeded
				}
			}
			if errors.Is(wErr, syscall.Errno(errorBrokenPipe)) || errors.Is(wErr, syscall.Errno(errorNoData)) || errors.Is(wErr, syscall.Errno(errorOperationAbort)) {
				return int(n), io.EOF
			}
			return int(n), wErr
		}
		return int(n), nil
	}
	if errors.Is(err, syscall.Errno(errorBrokenPipe)) || errors.Is(err, syscall.Errno(errorNoData)) || errors.Is(err, syscall.Errno(errorOperationAbort)) {
		return 0, io.EOF
	}
	return 0, err
}

func (c *pipeOverlappedConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	total := 0
	for total < len(p) {
		if c.closed.Load() {
			return total, io.ErrClosedPipe
		}
		_, _, _ = procResetEvent.Call(uintptr(c.writeEv))
		ol := syscall.Overlapped{HEvent: c.writeEv}
		c.olMu.Lock()
		c.activeWriteOL = &ol
		c.olMu.Unlock()
		var done uint32
		err := syscall.WriteFile(c.h, p[total:], &done, &ol)
		clearOL := func() {
			c.olMu.Lock()
			c.activeWriteOL = nil
			c.olMu.Unlock()
		}
		if err == nil {
			clearOL()
			total += int(done)
			continue
		}
		if errors.Is(err, syscall.Errno(errorIOPending)) {
			n, wErr := waitOverlapped(c.h, &ol, loadDeadline(&c.writeDL))
			clearOL()
			total += int(n)
			if wErr != nil {
				if !c.closed.Load() {
					if dl := loadDeadline(&c.writeDL); !dl.IsZero() && !time.Now().Before(dl) {
						return total, os.ErrDeadlineExceeded
					}
				}
				if errors.Is(wErr, syscall.Errno(errorBrokenPipe)) || errors.Is(wErr, syscall.Errno(errorNoData)) || errors.Is(wErr, syscall.Errno(errorOperationAbort)) {
					return total, io.ErrClosedPipe
				}
				return total, wErr
			}
			continue
		}
		clearOL()
		if errors.Is(err, syscall.Errno(errorBrokenPipe)) || errors.Is(err, syscall.Errno(errorNoData)) || errors.Is(err, syscall.Errno(errorOperationAbort)) {
			return total, io.ErrClosedPipe
		}
		return total, err
	}
	return total, nil
}

func (c *pipeOverlappedConn) Close() error {
	var retErr error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		// Retry CancelIoEx + TryLock until both Read/Write finish so Close cannot deadlock
		// with a goroutine that checked closed==false just before issuing ReadFile/WriteFile.
		gotR, gotW := false, false
		for !gotR || !gotW {
			_, _, _ = procCancelIoEx.Call(uintptr(c.h), 0)
			if !gotR {
				gotR = c.readMu.TryLock()
			}
			if !gotW {
				gotW = c.writeMu.TryLock()
			}
			if !gotR || !gotW {
				runtime.Gosched()
				time.Sleep(time.Millisecond)
			}
		}
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(c.h))
		retErr = syscall.CloseHandle(c.h)
		_ = syscall.CloseHandle(c.readEv)
		_ = syscall.CloseHandle(c.writeEv)
		c.writeMu.Unlock()
		c.readMu.Unlock()
	})
	return retErr
}

type winPipeListener struct {
	path     string
	closed   atomic.Bool
	activeMu sync.Mutex
	activeH  syscall.Handle
	firstH   syscall.Handle
}

func (l *winPipeListener) Addr() net.Addr { return pipeAddr(l.path) }

func (l *winPipeListener) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	l.activeMu.Lock()
	h := l.activeH
	fh := l.firstH
	l.firstH = 0
	if h != 0 && h != syscall.InvalidHandle {
		_, _, _ = procCancelIoEx.Call(uintptr(h), 0)
	}
	l.activeMu.Unlock()
	if fh != 0 && fh != syscall.InvalidHandle {
		_ = syscall.CloseHandle(fh)
	}
	// Fallback wake if Accept is between CreateNamedPipeW and ConnectNamedPipe.
	if p, err := syscall.UTF16PtrFromString(l.path); err == nil {
		if ch, cErr := syscall.CreateFile(p, genericReadWrite, 0, nil, openExisting, fileAttributeNormal, 0); cErr == nil {
			_ = syscall.CloseHandle(ch)
		}
	}
	return nil
}

func createSecuredPipeInstance(pipePath string, firstInstance bool) (syscall.Handle, error) {
	sd, err := currentUserPipeSecurityDescriptor()
	if err != nil {
		return syscall.InvalidHandle, err
	}
	defer func() { _, _, _ = procLocalFree.Call(sd) }()
	sa := syscall.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	p, err := syscall.UTF16PtrFromString(pipePath)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	openMode := uint32(pipeAccessDuplex | fileFlagOverlapped)
	if firstInstance {
		openMode |= fileFlagFirstPipeInstance
	}
	h, _, callErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(openMode),
		pipeTypeByte|pipeReadModeByte|pipeWait|pipeRejectRemote,
		pipeUnlimitedInst,
		64*1024,
		64*1024,
		0,
		uintptr(unsafe.Pointer(&sa)),
	)
	handle := syscall.Handle(h)
	if handle == syscall.InvalidHandle {
		return syscall.InvalidHandle, callErr
	}
	return handle, nil
}

func (l *winPipeListener) Accept() (net.Conn, error) {
	for {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		l.activeMu.Lock()
		handle := l.firstH
		l.firstH = 0
		l.activeMu.Unlock()
		if handle == 0 || handle == syscall.InvalidHandle {
			var err error
			handle, err = createSecuredPipeInstance(l.path, false)
			if err != nil {
				return nil, err
			}
		}
		ev, evErr := createManualResetEvent()
		if evErr != nil {
			_ = syscall.CloseHandle(handle)
			return nil, evErr
		}
		ol := syscall.Overlapped{HEvent: ev}
		l.activeMu.Lock()
		if l.closed.Load() {
			l.activeMu.Unlock()
			_ = syscall.CloseHandle(ev)
			_ = syscall.CloseHandle(handle)
			return nil, net.ErrClosed
		}
		l.activeH = handle
		l.activeMu.Unlock()

		r1, _, connErr := procConnectNamedPipe.Call(uintptr(handle), uintptr(unsafe.Pointer(&ol)))
		var connectOK bool
		if r1 != 0 {
			connectOK = true
		} else if errors.Is(connErr, syscall.Errno(errorPipeConnected)) {
			connectOK = true
		} else if errors.Is(connErr, syscall.Errno(errorIOPending)) {
			_, wErr := waitOverlapped(handle, &ol, time.Time{})
			connectOK = wErr == nil || errors.Is(wErr, syscall.Errno(errorPipeConnected))
		}
		l.activeMu.Lock()
		if l.activeH == handle {
			l.activeH = 0
		}
		l.activeMu.Unlock()
		_ = syscall.CloseHandle(ev)

		if !connectOK || l.closed.Load() {
			_ = syscall.CloseHandle(handle)
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			continue
		}
		conn, cErr := newPipeOverlappedConn(handle, pipeAddr(l.path))
		if cErr != nil {
			_ = syscall.CloseHandle(handle)
			return nil, cErr
		}
		return conn, nil
	}
}

// ListenLocalSocket creates a full-duplex overlapped Windows Named Pipe restricted strictly
// to the current user SID with remote client connections rejected.
func ListenLocalSocket(pipePath string) (net.Listener, error) {
	if pipePath == "" {
		return nil, errors.New("agent: empty Windows named pipe path")
	}
	if !strings.HasPrefix(strings.ToLower(pipePath), `\\.\pipe\`) {
		return nil, fmt.Errorf("agent: Windows named pipe path %q must start with \\\\.\\pipe\\", pipePath)
	}
	firstH, err := createSecuredPipeInstance(pipePath, true)
	if err != nil {
		return nil, fmt.Errorf("agent: create first named pipe instance %q: %w", pipePath, err)
	}
	return &winPipeListener{path: pipePath, firstH: firstH}, nil
}
