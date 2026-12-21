//go:build !unix

package workspace

import (
	"fmt"
	"os"
)

func openRegularNoFollowInRoot(root *os.Root, cleaned, displayPath string) (*os.File, error) {
	f, err := root.Open(cleaned)
	if err != nil {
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
	return os.Open(path)
}
