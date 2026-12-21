// Package httpx provides small, zero-dependency HTTP subpath, route-prefix,
// and JSON response helpers shared across graft server packages.
package httpx

import (
	"encoding/json"
	"net/http"
	"strings"
)

// NormalizeBasePath trims whitespace and trailing slashes, collapses duplicate internal slashes,
// and ensures non-empty prefixes start with "/". Empty inputs or "/" normalize to "".
// A leading "//" (protocol-relative prefix) is preserved so IsSafeBasePath rejects it explicitly.
func NormalizeBasePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if strings.HasPrefix(trimmed, "//") {
		return strings.TrimRight(trimmed, "/ \t\r\n")
	}
	trimmed = strings.TrimRight(trimmed, "/ \t\r\n")
	if trimmed == "" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	for strings.Contains(trimmed, "//") {
		trimmed = strings.ReplaceAll(trimmed, "//", "/")
	}
	trimmed = strings.TrimRight(trimmed, "/ \t\r\n")
	if trimmed == "" {
		return ""
	}
	return trimmed
}

// IsSafeBasePath validates a normalized HTTP subpath prefix (empty string or "/seg/...").
// Rejects protocol-relative "//", query/fragment/whitespace/quote/control chars, and ".." segments.
func IsSafeBasePath(bp string) bool {
	if bp == "" {
		return true
	}
	if !strings.HasPrefix(bp, "/") || strings.HasPrefix(bp, "//") {
		return false
	}
	for i := 0; i < len(bp); i++ {
		c := bp[i]
		valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '-' || c == '_' || c == '.'
		if !valid {
			return false
		}
	}
	for _, seg := range strings.Split(bp, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// BasePathPrefixes returns the mount prefixes for handlers exposed at both root
// and an optional normalized basePath.
func BasePathPrefixes(basePath string) []string {
	if basePath == "" {
		return []string{""}
	}
	return []string{"", basePath}
}

// WriteJSON writes a JSON response with no-store and nosniff security headers.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteErrorJSON writes the control-plane error envelope {"code": code, "error": code, "message": msg}.
func WriteErrorJSON(w http.ResponseWriter, status int, code, msg string) {
	if code == "" {
		code = ErrorCodeForStatus(status)
	}
	WriteJSON(w, status, map[string]any{
		"code":    code,
		"error":   code,
		"message": msg,
	})
}

// WriteMessageErrorJSON writes the provisioner error envelope {"code": code, "error": msg, "message": msg},
// preserving backward compatibility for callers that display the "error" string directly.
func WriteMessageErrorJSON(w http.ResponseWriter, status int, code, msg string) {
	if code == "" {
		code = ErrorCodeForStatus(status)
	}
	WriteJSON(w, status, map[string]any{
		"code":    code,
		"error":   msg,
		"message": msg,
	})
}

// ErrorCodeForStatus maps an HTTP error status code to a stable snake_case envelope code.
func ErrorCodeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "bad_request"
	case http.StatusUnauthorized:
		return "unauthorized"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusRequestEntityTooLarge:
		return "body_too_large"
	case http.StatusUnsupportedMediaType:
		return "unsupported_media_type"
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusInsufficientStorage:
		return "quota_exceeded"
	case http.StatusServiceUnavailable:
		return "unavailable"
	case http.StatusBadGateway:
		return "upstream_error"
	default:
		return "internal_error"
	}
}
