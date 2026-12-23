//go:build !linux && !darwin

package agent

import (
	"errors"
	"os"
)

var errReflinkUnsupported = errors.New("reflink copy-on-write is unsupported on this platform")

func cloneFileReflink(_, _ string, _ os.FileMode) error {
	return errReflinkUnsupported
}
