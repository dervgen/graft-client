//go:build !unix

package workspace

import (
	"os/exec"
	"time"

	"github.com/dervgen/graft-client/internal/gitx"
)

// ConfigureCommandCancellation delegates to gitx.ConfigureCommandCancellation.
func ConfigureCommandCancellation(cmd *exec.Cmd, waitDelay time.Duration) {
	gitx.ConfigureCommandCancellation(cmd, waitDelay)
}
