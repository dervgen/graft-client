//go:build !linux && !darwin && !freebsd && !windows

package agent

import (
	"errors"
	"net"
)

// ListenLocalSocket returns unsupported on platforms without Unix sockets or Windows named pipes.
func ListenLocalSocket(string) (net.Listener, error) {
	return nil, errors.New("agent: local socket IPC unsupported on this platform")
}
