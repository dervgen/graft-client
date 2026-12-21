//go:build unix

package devenv

import "syscall"

const (
	flagNoFollow  = syscall.O_NOFOLLOW
	flagDirectory = syscall.O_DIRECTORY
	flagNonBlock  = syscall.O_NONBLOCK
)
