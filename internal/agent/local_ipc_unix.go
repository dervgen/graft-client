//go:build darwin || freebsd

package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// ListenLocalSocket creates a 0600 Unix domain socket inside a 0700 directory.
func ListenLocalSocket(sockPath string) (net.Listener, error) {
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("agent: refusing symlink at socket path %q", sockPath)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("agent: existing non-socket file at %q", sockPath)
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
	return ln, nil
}
