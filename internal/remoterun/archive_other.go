//go:build !unix && !windows

package remoterun

import (
	"fmt"
	"os"
)

func refuseIfSymlink(target string) error {
	info, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return &os.PathError{Op: "open", Path: target, Err: fmt.Errorf("refusing symlink")}
	}
	return nil
}

func openArchiveFileNoFollow(dstPath string) (*os.File, error) {
	if err := refuseIfSymlink(dstPath); err != nil {
		return nil, err
	}
	return os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
}

func openReadFileNoFollow(srcPath string) (*os.File, error) {
	if err := refuseIfSymlink(srcPath); err != nil {
		return nil, err
	}
	return os.Open(srcPath)
}
