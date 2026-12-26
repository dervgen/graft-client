package agent

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
)

// CrashHandler receives a redacted panic fingerprint when a guarded goroutine or call panics.
type CrashHandler func(component, fingerprint string, recovered any)

func capturePanicFingerprint(recovered any) string {
	fp := toolspec.CaptureCrashFingerprint(recovered, debug.Stack(), nil)
	if len(fp.TopFrames) > 0 {
		return fp.ErrorType + ": " + strings.Join(fp.TopFrames, " <- ")
	}
	return fp.ErrorType
}

func logRecoveredPanic(logger *slog.Logger, component, fp string, recovered any) {
	if logger == nil {
		logger = slog.Default()
	}
	logger.Error("recovered panic in agent goroutine",
		"component", component,
		"fingerprint", fp,
		"panic_type", fmt.Sprintf("%T", recovered),
	)
}

// safeGo launches a goroutine guarded by recover(), producing a redacted crash fingerprint
// instead of tearing down the entire graft-agent process.
func safeGo(name string, logger *slog.Logger, onPanic CrashHandler, fn func()) {
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				fp := capturePanicFingerprint(rec)
				logRecoveredPanic(logger, name, fp, rec)
				if onPanic != nil {
					onPanic(name, fp, rec)
				}
			}
		}()
		fn()
	}()
}

// safeCall runs fn synchronously under recover(), returning panicked=true and a redacted fingerprint.
func safeCall(name string, logger *slog.Logger, onPanic CrashHandler, fn func()) (panicked bool, fp string) {
	defer func() {
		if rec := recover(); rec != nil {
			panicked = true
			fp = capturePanicFingerprint(rec)
			logRecoveredPanic(logger, name, fp, rec)
			if onPanic != nil {
				onPanic(name, fp, rec)
			}
		}
	}()
	fn()
	return false, ""
}

func panicCallResult(component, fp string) protocol.CallResult {
	return protocol.CallResult{
		Text:      fmt.Sprintf("%s: internal panic recovered in %s (fingerprint=%s)", toolspec.ErrCodeInternalPanic, component, fp),
		IsError:   true,
		ErrorCode: protocol.ErrorCode(toolspec.ErrCodeInternalPanic),
		Failure: &protocol.FailureInfo{
			Domain:     toolspec.DomainWorker,
			ErrorClass: toolspec.ErrClassInternalPanic,
			Retryable:  false,
			Hint:       "internal panic recovered safely without crashing the agent; run `graft-agent bugreport` if this repeats",
		},
		Telemetry: protocol.CallTelemetry{
			ErrorCode: string(toolspec.ErrCodeInternalPanic),
			Outcome:   "error",
		},
	}
}
