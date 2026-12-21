// Package gitx provides hardened git subprocess execution, ref validation,
// and process-group cancellation shared across graft packages.
package gitx

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// DefaultWaitDelay bounds how long exec waits for pipes after process cancellation.
const DefaultWaitDelay = 3 * time.Second

var safeGitRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/^{}~-]*$`)

// IsSafeRef validates single git refs/revisions without permitting option injection or range operators.
func IsSafeRef(ref string) bool {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.Contains(ref, "..") || strings.Contains(ref, "@{") {
		return false
	}
	return safeGitRefPattern.MatchString(ref)
}

// SafeBaseArgs returns git -c overrides that neutralize hook, fsmonitor, credential, ssh, diff.external, and pager execution vectors.
func SafeBaseArgs() []string {
	return []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.file.allow=never",
		"-c", "core.fsmonitor=false",
		"-c", "core.sshCommand=/bin/false",
		"-c", "diff.external=",
		"-c", "core.attributesFile=/dev/null",
		"-c", "credential.helper=",
		"-c", "core.pager=cat",
	}
}

// MinimalEnv builds a hardened git environment blocking interactive prompts and host gitconfig files.
func MinimalEnv(extraEnv []string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	return append(env, extraEnv...)
}

// CappedBuffer retains at most Limit bytes (when Limit > 0), discarding excess bytes
// and optionally invoking OnOverflow once when truncation begins.
type CappedBuffer struct {
	buf        bytes.Buffer
	Limit      int
	overflowed bool
	OnOverflow func()
}

// Write implements io.Writer, silently dropping bytes past Limit while marking Overflowed.
func (c *CappedBuffer) Write(p []byte) (int, error) {
	if c.Limit <= 0 {
		return c.buf.Write(p)
	}
	rem := c.Limit - c.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			return c.buf.Write(p)
		}
		_, _ = c.buf.Write(p[:rem])
	}
	if len(p) > 0 && !c.overflowed {
		c.overflowed = true
		if c.OnOverflow != nil {
			c.OnOverflow()
		}
	}
	return len(p), nil
}

// Bytes returns the retained bytes.
func (c *CappedBuffer) Bytes() []byte { return c.buf.Bytes() }

// String returns the retained output as a string.
func (c *CappedBuffer) String() string { return c.buf.String() }

// Len returns the number of retained bytes.
func (c *CappedBuffer) Len() int { return c.buf.Len() }

// Overflowed reports whether any written bytes exceeded Limit.
func (c *CappedBuffer) Overflowed() bool { return c.overflowed }

// Options configures a single hardened git subprocess execution.
type Options struct {
	Dir              string
	ExtraEnv         []string
	ConfigArgs       []string
	Stdin            io.Reader
	StdoutLimit      int
	StderrLimit      int
	CancelOnOverflow bool
	WaitDelay        time.Duration
}

// Result holds captured stdout/stderr and truncation metadata from Run.
type Result struct {
	Stdout    string
	Stderr    string
	Truncated bool
}

// Run executes git with hardened defaults (SafeBaseArgs, MinimalEnv, and process-group cancellation).
// On non-zero exit or cancellation, Run returns the captured Result alongside the command error so
// callers using CancelOnOverflow can inspect res.Truncated and partial res.Stdout explicitly.
func Run(ctx context.Context, opts Options, args ...string) (Result, error) {
	runCtx := ctx
	var cancel context.CancelFunc
	if opts.CancelOnOverflow {
		runCtx, cancel = context.WithCancel(ctx)
		defer cancel()
	}

	cfgArgs := opts.ConfigArgs
	if len(cfgArgs) == 0 {
		cfgArgs = SafeBaseArgs()
	}
	fullArgs := append(append([]string(nil), cfgArgs...), args...)

	cmd := exec.CommandContext(runCtx, "git", fullArgs...)
	waitDelay := opts.WaitDelay
	if waitDelay <= 0 {
		waitDelay = DefaultWaitDelay
	}
	ConfigureCommandCancellation(cmd, waitDelay)
	if opts.Dir != "" {
		cmd.Dir = opts.Dir
	}
	cmd.Env = MinimalEnv(opts.ExtraEnv)
	if opts.Stdin != nil {
		cmd.Stdin = opts.Stdin
	}

	stdout := &CappedBuffer{Limit: opts.StdoutLimit}
	if opts.CancelOnOverflow && cancel != nil {
		stdout.OnOverflow = cancel
	}
	stderr := &CappedBuffer{Limit: opts.StderrLimit}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	res := Result{
		Stdout:    stdout.String(),
		Stderr:    stderr.String(),
		Truncated: stdout.Overflowed(),
	}
	if err != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			return res, err
		}
		return res, fmt.Errorf("%s: %w", msg, err)
	}
	return res, nil
}
