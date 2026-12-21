package telemetry

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/httpx"
)

// HTTPOptions configures HTTP tracing, RED metrics, panic recovery, and access logging.
type HTTPOptions struct {
	Logger       *slog.Logger
	Metrics      *Metrics
	OTLP         *OTLPExporter
	BasePath     string
	TrustProxies []*net.IPNet
}

type statusCapturingWriter struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int
	wroteHeader  bool
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.statusCode = code
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytesWritten += n
	return n, err
}

func (w *statusCapturingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// HTTPMiddleware wraps next with panic recovery, W3C TraceContext correlation, RED metrics, and structured logging.
func HTTPMiddleware(opts HTTPOptions) func(http.Handler) http.Handler {
	basePath := httpx.NormalizeBasePath(opts.BasePath)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ctx, tc := EnsureTraceContext(r)
			r = r.WithContext(ctx)

			w.Header().Set("X-Trace-Id", tc.TraceID)
			w.Header().Set("X-Request-Id", tc.RequestID)

			route := NormalizeRoute(basePath, r.URL.Path)
			if opts.Metrics != nil {
				opts.Metrics.HTTPRequestsInFlight.Add(1, "graft")
				defer opts.Metrics.HTTPRequestsInFlight.Add(-1, "graft")
			}

			sw := &statusCapturingWriter{
				ResponseWriter: w,
				statusCode:     http.StatusOK,
			}

			defer func() {
				if rec := recover(); rec != nil {
					if errVal, ok := rec.(error); ok && errors.Is(errVal, http.ErrAbortHandler) {
						panic(rec)
					}
					if opts.Metrics != nil {
						opts.Metrics.PanicsTotal.Inc("http")
					}
					if opts.Logger != nil {
						opts.Logger.ErrorContext(ctx, "recovered panic in HTTP handler",
							"panic", rec,
							"method", r.Method,
							"route", route,
							"stack", string(debug.Stack()),
						)
					}
					if !sw.wroteHeader {
						sw.Header().Set("Content-Type", "application/json")
						sw.Header().Set("X-Content-Type-Options", "nosniff")
						sw.Header().Set("Cache-Control", "no-store")
						sw.WriteHeader(http.StatusInternalServerError)
						_ = json.NewEncoder(sw).Encode(map[string]any{
							"code":     "internal_error",
							"error":    "internal_error",
							"message":  "internal server error",
							"trace_id": tc.TraceID,
						})
					}
				}

				end := time.Now()
				dur := end.Sub(start)
				statusStr := strconv.Itoa(sw.statusCode)
				normMethod := NormalizeHTTPMethod(r.Method)
				if opts.Metrics != nil {
					opts.Metrics.HTTPRequestsTotal.Inc("graft", normMethod, route, statusStr)
					opts.Metrics.HTTPRequestDuration.Observe(dur.Seconds(), "graft", normMethod, route)
				}
				if opts.OTLP != nil {
					opts.OTLP.Emit(SpanRecord{
						TraceID:      tc.TraceID,
						SpanID:       tc.SpanID,
						ParentSpanID: tc.ParentSpanID,
						Name:         normMethod + " " + route,
						Kind:         2, // SPAN_KIND_SERVER
						StatusCode:   sw.statusCode,
						StartTime:    start,
						EndTime:      end,
						Attrs: map[string]string{
							"http.method":      normMethod,
							"http.route":       route,
							"http.status_code": statusStr,
						},
					})
				}
				if opts.Logger != nil {
					clientIP := ""
					if ip := ExtractEffectiveIP(r, opts.TrustProxies); ip != nil {
						clientIP = ip.String()
					}
					level := slog.LevelInfo
					switch {
					case route == "/healthz":
						level = slog.LevelDebug
					case sw.statusCode >= 500:
						level = slog.LevelError
					case r.Method == http.MethodGet && route == "/mcp" && sw.statusCode == http.StatusMethodNotAllowed:
						// Streamable HTTP clients probe GET /mcp for optional server-initiated SSE streams;
						// 405 Method Not Allowed with Allow: POST, DELETE is an expected protocol response.
						level = slog.LevelInfo
					case sw.statusCode >= 400:
						level = slog.LevelWarn
					}
					opts.Logger.Log(ctx, level, "http request",
						"method", normMethod,
						"route", route,
						"status", sw.statusCode,
						"duration_ms", dur.Milliseconds(),
						"bytes_out", sw.bytesWritten,
						"client_ip", clientIP,
						"user_agent", truncateToken(r.UserAgent(), 120),
					)
				}
			}()

			next.ServeHTTP(sw, r)
		})
	}
}

// NormalizeHTTPMethod restricts HTTP method metric labels to a bounded set of standard verbs.
func NormalizeHTTPMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

// NormalizeRoute converts dynamic URL path parameters into bounded template patterns for metrics/logs.
func NormalizeRoute(basePath, rawPath string) string {
	p := rawPath
	if basePath != "" && (p == basePath || strings.HasPrefix(p, basePath+"/")) {
		rest := strings.TrimPrefix(p, basePath)
		if rest == "" || rest == "/" {
			return "/mcp"
		}
		p = rest
	}
	if p == "" {
		return "/"
	}

	switch {
	case p == "/mcp" || p == "/healthz" || p == "/readyz" || p == "/metrics":
		return p
	case strings.HasPrefix(p, "/console"):
		if strings.HasPrefix(p, "/console/assets/") {
			return "/console/assets/*"
		}
		return "/console/*"
	case strings.HasPrefix(p, "/.well-known/"):
		return "/.well-known/*"
	case p == "/oauth/authorize" || p == "/oauth/authorize/done" || p == "/oauth/token" || p == "/oauth/register" || p == "/oauth/revoke":
		return p
	case strings.HasPrefix(p, "/oauth/"):
		return "/oauth/*"
	case p == "/api/v1/workspaces" || p == "/api/v1/workspaces/clone" || p == "/api/v1/workspaces/fork" || p == "/api/v1/gc" || p == "/api/v1/reconcile" || p == "/api/v1/diagnostics" || p == "/api/v1/connection-info" || p == "/api/v1/gemini-skill":
		return p
	case p == "/api/v1/auth/mode" ||
		p == "/api/v1/auth/oidc/authorize" ||
		p == "/api/v1/auth/oidc/callback" ||
		p == "/api/v1/auth/oidc/logout" ||
		p == "/api/v1/auth/oidc/me":
		return p
	case strings.HasPrefix(p, "/api/v1/auth/"):
		return "/api/v1/auth/*"
	case p == "/api/v1/runners/jobs":
		return p
	case strings.HasPrefix(p, "/api/v1/runners/jobs/"):
		rest := strings.TrimPrefix(p, "/api/v1/runners/jobs/")
		if strings.HasSuffix(rest, "/cancel") {
			return "/api/v1/runners/jobs/{id}/cancel"
		}
		if strings.HasSuffix(rest, "/artifacts") {
			return "/api/v1/runners/jobs/{id}/artifacts"
		}
		return "/api/v1/runners/jobs/{id}"
	case p == "/api/v1/github-keys" || p == "/api/v1/oauth/clients" || p == "/api/v1/oauth/settings" ||
		p == "/api/v1/ssh-targets" || p == "/api/v1/colab-accounts" || p == "/api/v1/colab-leases":
		return p
	case strings.HasPrefix(p, "/api/v1/ssh-targets/"):
		if strings.HasSuffix(p, "/verify") {
			return "/api/v1/ssh-targets/{id}/verify"
		}
		return "/api/v1/ssh-targets/{id}"
	case strings.HasPrefix(p, "/api/v1/colab-accounts/"):
		if strings.HasSuffix(p, "/verify") {
			return "/api/v1/colab-accounts/{id}/verify"
		}
		return "/api/v1/colab-accounts/{id}"
	case strings.HasPrefix(p, "/api/v1/colab-leases/"):
		if strings.HasSuffix(p, "/release") {
			return "/api/v1/colab-leases/{id}/release"
		}
		return "/api/v1/colab-leases/{id}"
	case strings.HasPrefix(p, "/api/v1/github-keys/"):
		if strings.HasSuffix(p, "/verify") {
			return "/api/v1/github-keys/{id}/verify"
		}
		return "/api/v1/github-keys/{id}"
	case strings.HasPrefix(p, "/api/v1/oauth/clients/"):
		if strings.HasSuffix(p, "/revoke-tokens") {
			return "/api/v1/oauth/clients/{id}/revoke-tokens"
		}
		return "/api/v1/oauth/clients/{id}"
	case strings.HasPrefix(p, "/api/v1/workspaces/"):
		rest := strings.TrimPrefix(p, "/api/v1/workspaces/")
		for _, suffix := range []string{"/sync", "/patch", "/push", "/pulls", "/pr/merge", "/rebase", "/init-env"} {
			if strings.HasSuffix(rest, suffix) {
				return "/api/v1/workspaces/{id}" + suffix
			}
		}
		if !strings.Contains(rest, "/") {
			return "/api/v1/workspaces/{id}"
		}
		return "/api/v1/workspaces/{id}/*"
	case p == "/api/v1/env/status" || p == "/api/v1/env/toolchains/install" || p == "/api/v1/env/cache/gc":
		return p
	case strings.HasPrefix(p, "/api/v1/repos/") && strings.HasSuffix(p, "/refs"):
		return "/api/v1/repos/{repo}/refs"
	case p == "/api/v1/telemetry/summary" || p == "/api/v1/telemetry/sessions" || p == "/api/v1/telemetry/feedback" || p == "/api/v1/telemetry/export":
		return p
	case strings.HasPrefix(p, "/api/v1/telemetry/sessions/"):
		return "/api/v1/telemetry/sessions/{session_id}"
	case strings.HasPrefix(p, "/api/v1/telemetry/interactions/"):
		return "/api/v1/telemetry/interactions/{interaction_id}"
	case p == "/api/v1/fleets":
		return p
	case strings.HasPrefix(p, "/api/v1/fleets/"):
		rest := strings.TrimPrefix(p, "/api/v1/fleets/")
		slashes := strings.Count(rest, "/")
		if slashes == 1 {
			for _, suffix := range []string{"/import", "/sync", "/sync-status", "/overview"} {
				if strings.HasSuffix(rest, suffix) {
					return "/api/v1/fleets/{id}" + suffix
				}
			}
		}
		if slashes == 0 && rest != "" {
			return "/api/v1/fleets/{id}"
		}
		return "/api/v1/fleets/{id}/*"
	case p == "/api/v1/reviews":
		return p
	case strings.HasPrefix(p, "/api/v1/reviews/"):
		rest := strings.TrimPrefix(p, "/api/v1/reviews/")
		slashes := strings.Count(rest, "/")
		if slashes == 1 {
			for _, suffix := range []string{"/summary", "/export", "/repos", "/findings"} {
				if strings.HasSuffix(rest, suffix) {
					return "/api/v1/reviews/{id}" + suffix
				}
			}
		}
		if slashes == 2 {
			parts := strings.Split(rest, "/")
			if parts[0] != "" && parts[1] == "findings" && parts[2] != "" {
				return "/api/v1/reviews/{id}/findings/{finding_id}"
			}
		}
		if slashes == 0 && rest != "" {
			return "/api/v1/reviews/{id}"
		}
		return "/api/v1/reviews/{id}/*"
	case strings.HasPrefix(p, "/api/v1/"):
		return "/api/v1/*"
	default:
		return "/other"
	}
}

func truncateToken(s string, maxChars int) string {
	return truncateUTF8Bytes(strings.TrimSpace(s), maxChars)
}
