//go:build linux

package agent

import (
	"fmt"
	"os"
	"syscall"
)

// linuxIoctlFICLONE is the Linux FICLONE ioctl number (_IOW(0x94, 9, int)).
const linuxIoctlFICLONE = 0x40049409

// cloneFileReflink performs a zero-copy copy-on-write clone of src into dst using
// the Linux FICLONE ioctl (supported on XFS, Btrfs, and bcachefs).
func cloneFileReflink(srcPath, dstPath string, mode os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, dst.Fd(), linuxIoctlFICLONE, src.Fd())
	closeErr := dst.Close()
	if errno != 0 {
		_ = os.Remove(dstPath)
		return fmt.Errorf("ficlone ioctl: %w", errno)
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return closeErr
	}
	return nil
}
