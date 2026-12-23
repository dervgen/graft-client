//go:build windows

package agent

import (
	"context"
	"syscall"
	"unsafe"
)

type memoryStatusEx struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

func probeTotalMemoryGB(_ context.Context) int {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")
	var st memoryStatusEx
	st.dwLength = uint32(unsafe.Sizeof(st))
	ret, _, _ := proc.Call(uintptr(unsafe.Pointer(&st)))
	if ret == 0 {
		return 0
	}
	return int(st.ullTotalPhys / (1024 * 1024 * 1024))
}

func probeGPU(ctx context.Context) (bool, string, string, int) {
	return probeNvidiaSMI(ctx)
}
