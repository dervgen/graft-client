package telemetry

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
)

// LogConfig controls structured slog emission.
type LogConfig struct {
	Level     string
	Format    string
	AddSource bool
}

type traceContextHandler struct {
	inner    slog.Handler
	redactor *Redactor
}

func (h *traceContextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *traceContextHandler) Handle(ctx context.Context, rec slog.Record) error {
	clone := slog.NewRecord(rec.Time, rec.Level, h.redactMsg(rec.Message), rec.PC)
	if tc, ok := TraceFromContext(ctx); ok {
		if tc.TraceID != "" {
			clone.AddAttrs(slog.String("trace_id", tc.TraceID))
		}
		if tc.SpanID != "" {
			clone.AddAttrs(slog.String("span_id", tc.SpanID))
		}
		if tc.RequestID != "" {
			clone.AddAttrs(slog.String("request_id", tc.RequestID))
		}
	}
	if sid := SessionFromContext(ctx); sid != "" {
		clone.AddAttrs(slog.String("session_id", sid))
	}
	if wsID := WorkspaceFromContext(ctx); wsID != "" {
		clone.AddAttrs(slog.String("workspace_id", wsID))
	}
	rec.Attrs(func(a slog.Attr) bool {
		clone.AddAttrs(h.sanitizeAttr(a))
		return true
	})
	return h.inner.Handle(ctx, clone)
}

func (h *traceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	sanitized := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		sanitized[i] = h.sanitizeAttr(a)
	}
	return &traceContextHandler{
		inner:    h.inner.WithAttrs(sanitized),
		redactor: h.redactor,
	}
}

func (h *traceContextHandler) WithGroup(name string) slog.Handler {
	return &traceContextHandler{
		inner:    h.inner.WithGroup(name),
		redactor: h.redactor,
	}
}

func (h *traceContextHandler) redactMsg(msg string) string {
	if h.redactor == nil {
		return msg
	}
	return h.redactor.RedactString(msg)
}

func (h *traceContextHandler) sanitizeAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if IsSensitiveKey(a.Key) {
		return slog.String(a.Key, redactedMarker)
	}
	if h.redactor == nil {
		return a
	}
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, h.redactor.RedactString(a.Value.String()))
	case slog.KindGroup:
		group := a.Value.Group()
		out := make([]slog.Attr, len(group))
		for i, sub := range group {
			out[i] = h.sanitizeAttr(sub)
		}
		return slog.GroupAttrs(a.Key, out...)
	case slog.KindAny:
		if errVal, ok := a.Value.Any().(error); ok && errVal != nil {
			return slog.String(a.Key, h.redactor.RedactString(errVal.Error()))
		}
		return slog.Any(a.Key, h.redactor.RedactAny(a.Value.Any()))
	default:
		return a
	}
}

// ParseLogLevel parses debug/info/warn/error into slog.Level (defaulting to Info).
func ParseLogLevel(raw string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// NewLogger constructs a structured slog.Logger with automatic trace context injection and secret redaction.
func NewLogger(cfg LogConfig, out io.Writer, redactor *Redactor, serviceVersion string) *slog.Logger {
	if out == nil {
		out = os.Stderr
	}
	opts := &slog.HandlerOptions{
		Level:     ParseLogLevel(cfg.Level),
		AddSource: cfg.AddSource,
	}
	var base slog.Handler
	if strings.EqualFold(strings.TrimSpace(cfg.Format), "text") ||
		strings.EqualFold(strings.TrimSpace(cfg.Format), "console") {
		base = slog.NewTextHandler(out, opts)
	} else {
		base = slog.NewJSONHandler(out, opts)
	}
	wrapped := &traceContextHandler{
		inner:    base,
		redactor: redactor,
	}
	logger := slog.New(wrapped).With("service", "graft")
	if serviceVersion != "" {
		logger = logger.With("version", serviceVersion)
	}
	return logger
}
