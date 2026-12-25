package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/dervgen/graft-client/internal/sandbox"
)

// runPrewarmNetBridge executes inside `bwrap --unshare-net` to bridge an ephemeral
// container-local 127.0.0.1 HTTP(S) proxy listener to the host's bind-mounted SSRF
// proxy Unix Domain Socket, then runs the target prewarm command.
//
// Usage: graft-agent _prewarm-netbridge --uds <sockPath> -- <bin> [args...]
func runPrewarmNetBridge(args []string) int {
	var udsPath string
	var childArgv []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			childArgv = args[i+1:]
			break
		}
		if v, ok := strings.CutPrefix(a, "--uds="); ok {
			udsPath = strings.TrimSpace(v)
			continue
		}
		if a == "--uds" && i+1 < len(args) {
			udsPath = strings.TrimSpace(args[i+1])
			i++
			continue
		}
	}
	if udsPath == "" || len(childArgv) == 0 {
		_, _ = fmt.Fprintln(os.Stderr, "usage: graft-agent _prewarm-netbridge --uds <sock> -- <bin> [args...]")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := sandbox.RunLocalTCPToUDSBridge(ctx, udsPath, childArgv); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		_, _ = fmt.Fprintf(os.Stderr, "prewarm-netbridge: %v\n", err)
		return 1
	}
	return 0
}
