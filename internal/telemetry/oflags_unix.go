//go:build unix

package telemetry

import "syscall"

const (
	flagNoFollow = syscall.O_NOFOLLOW
	flagNonBlock = syscall.O_NONBLOCK
)
