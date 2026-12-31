package agent

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/solum/core/trace"
)

// NewLogHandler returns a slog.Handler that writes redacted logs to agent.log
// and optionally mirrors human-readable text logs to mirror (e.g. os.Stdout).
func (s *ActivityStore) NewLogHandler(mirror io.Writer) slog.Handler {
	lvl := trace.ParseLogLevel(s.LoggingConfig().Level)
	var mirrorHandler slog.Handler
	if mirror != nil {
		mirrorHandler = slog.NewTextHandler(mirror, &slog.HandlerOptions{Level: lvl})
	}
	return &activityLogHandler{
		store:    s,
		minLevel: lvl,
		mirror:   mirrorHandler,
	}
}

type activityLogHandler struct {
	mirror   slog.Handler
	store    *ActivityStore
	attrs    []slog.Attr
	groups   []string
	minLevel slog.Level
}

func (h *activityLogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.minLevel
}

func (h *activityLogHandler) sanitizeValue(key string, v slog.Value) any {
	v = v.Resolve()
	if redact.IsSensitiveKey(key) {
		return "[REDACTED]"
	}
	switch v.Kind() {
	case slog.KindString:
		return h.store.sanitizeString(v.String(), maxPreviewBytes)
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		return v.Float64()
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().UTC().Format(time.RFC3339Nano)
	case slog.KindGroup:
		m := make(map[string]any)
		for _, a := range v.Group() {
			m[a.Key] = h.sanitizeValue(a.Key, a.Value)
		}
		return m
	case slog.KindAny:
		if errVal, ok := v.Any().(error); ok && errVal != nil {
			return h.store.sanitizeString(errVal.Error(), maxPreviewBytes)
		}
		if h.store.redactor != nil {
			return h.store.redactor.RedactAny(v.Any())
		}
		return v.Any()
	default:
		return h.store.sanitizeString(v.String(), maxPreviewBytes)
	}
}

func (h *activityLogHandler) sanitizeMirrorAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if redact.IsSensitiveKey(a.Key) {
		return slog.String(a.Key, "[REDACTED]")
	}
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, h.store.sanitizeString(v.String(), maxPreviewBytes))
	case slog.KindGroup:
		groupAttrs := v.Group()
		safeGroup := make([]slog.Attr, len(groupAttrs))
		for i, ga := range groupAttrs {
			safeGroup[i] = h.sanitizeMirrorAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(safeGroup...)}
	case slog.KindAny:
		if errVal, ok := v.Any().(error); ok && errVal != nil {
			return slog.String(a.Key, h.store.sanitizeString(errVal.Error(), maxPreviewBytes))
		}
		if h.store.redactor != nil {
			return slog.Any(a.Key, h.store.redactor.RedactAny(v.Any()))
		}
		return slog.Attr{Key: a.Key, Value: v}
	default:
		return slog.Attr{Key: a.Key, Value: v}
	}
}

func (h *activityLogHandler) Handle(ctx context.Context, rec slog.Record) error {
	attrs := make(map[string]any)
	ctxAttrs := make([]slog.Attr, 0, 6)
	if sid := trace.SessionFromContext(ctx); sid != "" {
		ctxAttrs = append(ctxAttrs, slog.String("session_id", sid))
	}
	if attr, ok := trace.AttributionFromContext(ctx); ok {
		if attr.ClientSessionID != "" {
			ctxAttrs = append(ctxAttrs, slog.String("client_session_id", attr.ClientSessionID))
		}
		if attr.ParentSessionID != "" {
			ctxAttrs = append(ctxAttrs, slog.String("parent_session_id", attr.ParentSessionID))
		}
		if attr.SubAgentID != "" {
			ctxAttrs = append(ctxAttrs, slog.String("sub_agent_id", attr.SubAgentID))
		}
		if attr.SubAgentRole != "" {
			ctxAttrs = append(ctxAttrs, slog.String("sub_agent_role", attr.SubAgentRole))
		}
		if attr.Source != "" {
			ctxAttrs = append(ctxAttrs, slog.String("attribution_source", string(attr.Source)))
		}
	}
	for _, a := range ctxAttrs {
		attrs[a.Key] = h.sanitizeValue(a.Key, a.Value)
	}
	apply := func(a slog.Attr) {
		target := attrs
		for _, g := range h.groups {
			sub, ok := target[g].(map[string]any)
			if !ok {
				sub = make(map[string]any)
				target[g] = sub
			}
			target = sub
		}
		target[a.Key] = h.sanitizeValue(a.Key, a.Value)
	}
	for _, a := range h.attrs {
		apply(a)
	}
	rec.Attrs(func(a slog.Attr) bool {
		apply(a)
		return true
	})
	if len(attrs) == 0 {
		attrs = nil
	}
	_ = h.store.appendLogEntry(LogEntry{
		Time:  rec.Time.UTC(),
		Level: rec.Level.String(),
		Msg:   rec.Message,
		Attrs: attrs,
	})
	if h.mirror != nil && h.mirror.Enabled(ctx, rec.Level) {
		// Redact mirrored record text/attrs too so stdout never leaks registered secrets.
		safe := slog.NewRecord(rec.Time, rec.Level, h.store.sanitizeString(rec.Message, maxFullPayloadBytes), rec.PC)
		seen := make(map[string]struct{}, len(ctxAttrs))
		rec.Attrs(func(a slog.Attr) bool {
			seen[a.Key] = struct{}{}
			return true
		})
		for _, a := range ctxAttrs {
			if _, override := seen[a.Key]; !override {
				safe.AddAttrs(h.sanitizeMirrorAttr(a))
			}
		}
		rec.Attrs(func(a slog.Attr) bool {
			safe.AddAttrs(h.sanitizeMirrorAttr(a))
			return true
		})
		_ = h.mirror.Handle(ctx, safe)
	}
	return nil
}

func (h *activityLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	merged = append(merged, attrs...)
	var m slog.Handler
	if h.mirror != nil {
		safeAttrs := make([]slog.Attr, len(attrs))
		for i, a := range attrs {
			safeAttrs[i] = h.sanitizeMirrorAttr(a)
		}
		m = h.mirror.WithAttrs(safeAttrs)
	}
	return &activityLogHandler{
		store:    h.store,
		minLevel: h.minLevel,
		mirror:   m,
		attrs:    merged,
		groups:   slices.Clone(h.groups),
	}
}

func (h *activityLogHandler) WithGroup(name string) slog.Handler {
	if strings.TrimSpace(name) == "" {
		return h
	}
	groups := make([]string, 0, len(h.groups)+1)
	groups = append(groups, h.groups...)
	groups = append(groups, name)
	var m slog.Handler
	if h.mirror != nil {
		m = h.mirror.WithGroup(name)
	}
	return &activityLogHandler{
		store:    h.store,
		minLevel: h.minLevel,
		mirror:   m,
		attrs:    slices.Clone(h.attrs),
		groups:   groups,
	}
}
