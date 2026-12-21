//go:build windows

package remoterun

import (
	"fmt"
	"os"
	"syscall"
)

const (
	fileFlagOpenReparsePoint = 0x00200000
	fileAttrReparsePoint     = 0x00000400
)

func openFileNoFollowWindows(target string, access uint32, createMode uint32, truncate bool) (*os.File, error) {
	pathPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return nil, err
	}
	share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE)
	h, err := syscall.CreateFile(
		pathPtr,
		access,
		share,
		nil,
		createMode,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: target, Err: err}
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, &os.PathError{Op: "stat", Path: target, Err: err}
	}
	if info.FileAttributes&fileAttrReparsePoint != 0 {
		_ = syscall.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: target, Err: fmt.Errorf("refusing symlink or reparse point")}
	}
	f := os.NewFile(uintptr(h), target)
	if truncate {
		if err := f.Truncate(0); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

func openArchiveFileNoFollow(dstPath string) (*os.File, error) {
	return openFileNoFollowWindows(dstPath, syscall.GENERIC_WRITE, syscall.OPEN_ALWAYS, true)
}

func openReadFileNoFollow(srcPath string) (*os.File, error) {
	return openFileNoFollowWindows(srcPath, syscall.GENERIC_READ, syscall.OPEN_EXISTING, false)
}
