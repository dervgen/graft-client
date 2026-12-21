//go:build unix

package workspace

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func openRegularNoFollowInRoot(root *os.Root, cleaned, displayPath string) (*os.File, error) {
	f, err := root.OpenFile(cleaned, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: symlink refused at %q", ErrPathEscape, displayPath)
		}
		return nil, wrapRootError(err, displayPath)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, fmt.Errorf("workspace: %q is a directory", displayPath)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrPathEscape, displayPath)
	}
	return f, nil
}

func openFileNoFollowNonBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
