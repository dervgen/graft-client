package agent

import (
	"context"
	"crypto/rand"
	"math/big"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/gitx"
)

const (
	readOnlyGitMaxAttempts = 3
)

var (
	readOnlyGitBaseDelays = []time.Duration{
		400 * time.Millisecond,
		1200 * time.Millisecond,
	}
	gitRunForRetry = gitx.Run
	gitRetrySleep  = sleepWithContext
)

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func jitteredBackoffDelay(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	span := int64(base / 2)
	if span <= 0 {
		return base
	}
	n, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return base
	}
	// Apply +/- 25% bounded jitter to avoid synchronized retry storms across fleet repos.
	offset := time.Duration(n.Int64()) - (base / 4)
	d := base + offset
	if d < 0 {
		return 0
	}
	return d
}

// isRetryableReadOnlyGitOp enforces NEG-41-04: only strictly read-only, idempotent
// git network operations (fetch / ls-remote) may be retried on transient failures.
// Mutating operations such as push/commit/rebase are never retried automatically.
func isRetryableReadOnlyGitOp(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "fetch", "ls-remote":
		return true
	default:
		return false
	}
}

// runReadOnlyGitWithRetry runs gitx.Run and retries bounded transient network/TLS
// interruptions strictly for read-only idempotent git operations (fetch, ls-remote).
func runReadOnlyGitWithRetry(ctx context.Context, domain string, opts gitx.Options, args ...string) (gitx.Result, toolspec.FailureInfo, error) {
	maxAttempts := 1
	if isRetryableReadOnlyGitOp(args) {
		maxAttempts = readOnlyGitMaxAttempts
	}

	var (
		lastRes  gitx.Result
		lastInfo toolspec.FailureInfo
		lastErr  error
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		res, err := gitRunForRetry(ctx, opts, args...)
		if err == nil {
			return res, toolspec.FailureInfo{}, nil
		}
		lastRes = res
		lastErr = err
		lastInfo = toolspec.ClassifyGitStderr(domain, res.Stderr)
		if !lastInfo.Retryable || attempt+1 >= maxAttempts || ctx.Err() != nil {
			return lastRes, lastInfo, lastErr
		}
		delay := readOnlyGitBaseDelays[min(attempt, len(readOnlyGitBaseDelays)-1)]
		if sleepErr := gitRetrySleep(ctx, jitteredBackoffDelay(delay)); sleepErr != nil {
			return lastRes, lastInfo, lastErr
		}
	}
	return lastRes, lastInfo, lastErr
}
