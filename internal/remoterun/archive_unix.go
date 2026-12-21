//go:build unix

package remoterun

import (
	"os"
	"syscall"
)

func openArchiveFileNoFollow(dstPath string) (*os.File, error) {
	return os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
}

func openReadFileNoFollow(srcPath string) (*os.File, error) {
	return os.OpenFile(srcPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}
