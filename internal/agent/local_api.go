package agent

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/dervgen/graft-common/httpx"
)

// LocalAPIServer serves the loopback-only authenticated HTTP API consumed by the
// Electron desktop configuration UI (memory limits, directory access, GitHub/GitLab,
// and local operation history / logs).
type LocalAPIServer struct {
	configPath string
	token      string
	version    string
	hasBwrap   bool
	gitStore   *GitHostStore

	cfgMu      sync.Mutex
	actMu      sync.RWMutex
	activity   *ActivityStore
	onShutdown func()
}

// SetShutdownHandler registers an optional callback invoked asynchronously after
// POST /local/v1/shutdown succeeds so Electron can trigger graceful SQLite WAL checkpointing.
func (s *LocalAPIServer) SetShutdownHandler(fn func()) {
	s.actMu.Lock()
	s.onShutdown = fn
	s.actMu.Unlock()
}

// SetActivityStore attaches the local ActivityStore backing /local/v1/operations and /local/v1/logs.
func (s *LocalAPIServer) SetActivityStore(store *ActivityStore) {
	s.actMu.Lock()
	s.activity = store
	s.actMu.Unlock()
}

func (s *LocalAPIServer) getActivity() *ActivityStore {
	s.actMu.RLock()
	st := s.activity
	s.actMu.RUnlock()
	return st
}

// NewLocalAPIServer constructs a LocalAPIServer enforcing a non-empty bearer token.
func NewLocalAPIServer(configPath, token, version string, hasBwrap bool, gitStore *GitHostStore) (*LocalAPIServer, error) {
	tok := strings.TrimSpace(token)
	if len(tok) < 16 {
		return nil, errors.New("agent: local API bearer token must be at least 16 characters")
	}
	if gitStore == nil {
		return nil, errors.New("agent: GitHostStore is required")
	}
	return &LocalAPIServer{
		configPath: configPath,
		token:      tok,
		version:    version,
		hasBwrap:   hasBwrap,
		gitStore:   gitStore,
	}, nil
}

// IsLoopbackBind reports whether addr strictly targets localhost / loopback.
func IsLoopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	h := strings.Trim(strings.ToLower(host), "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// IsLoopbackURL reports whether rawURL parses cleanly and targets localhost / loopback.
func IsLoopbackURL(rawURL string) bool {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return false
	}
	if !strings.Contains(trimmed, "://") {
		return IsLoopbackBind(trimmed)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return IsLoopbackBind(u.Hostname())
}

// Handler returns the authenticated HTTP router for /local/v1/*.
func (s *LocalAPIServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /local/v1/status", s.withAuth(s.handleStatus))
	mux.HandleFunc("GET /local/v1/config", s.withAuth(s.handleGetConfig))
	mux.HandleFunc("PUT /local/v1/config", s.withAuth(s.handlePutConfig))
	mux.HandleFunc("POST /local/v1/projects/check", s.withAuth(s.handleCheckProject))
	mux.HandleFunc("GET /local/v1/git-accounts", s.withAuth(s.handleListGit))
	mux.HandleFunc("POST /local/v1/git-accounts", s.withAuth(s.handleAddGit))
	mux.HandleFunc("POST /local/v1/git-accounts/{id}/verify", s.withAuth(s.handleVerifyGit))
	mux.HandleFunc("DELETE /local/v1/git-accounts/{id}", s.withAuth(s.handleDeleteGit))
	mux.HandleFunc("GET /local/v1/operations", s.withAuth(s.handleListOperations))
	mux.HandleFunc("DELETE /local/v1/operations", s.withAuth(s.handleClearOperations))
	mux.HandleFunc("GET /local/v1/sessions", s.withAuth(s.handleListSessions))
	mux.HandleFunc("GET /local/v1/commands", s.withAuth(s.handleListCommands))
	mux.HandleFunc("GET /local/v1/files", s.withAuth(s.handleListFileAccesses))
	mux.HandleFunc("GET /local/v1/prs", s.withAuth(s.handleListPullRequests))
	mux.HandleFunc("GET /local/v1/logs", s.withAuth(s.handleListLogs))
	mux.HandleFunc("DELETE /local/v1/logs", s.withAuth(s.handleClearLogs))
	mux.HandleFunc("POST /local/v1/shutdown", s.withAuth(s.handleShutdown))
	return mux
}

func (s *LocalAPIServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := strings.TrimSpace(r.Header.Get("Authorization"))
		scheme, got, ok := strings.Cut(hdr, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(s.token)) != 1 {
			httpx.WriteErrorJSON(w, http.StatusUnauthorized, "unauthorized", "valid local API bearer token required")
			return
		}
		next(w, r)
	}
}

func decodeLocalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	defer func() { _ = r.Body.Close() }()
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_json", "malformed JSON request")
		return false
	}
	var extra struct{}
	if err := dec.Decode(&extra); err != io.EOF {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_json", "unexpected trailing JSON data")
		return false
	}
	return true
}

func (s *LocalAPIServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	_, tokErr := LoadToken(cfg.TokenFile)
	tier := DetectDefaultSandboxTier(cfg.AllowUnsandboxed, s.hasBwrap)
	opsCount, logsCount := 0, 0
	logsDir := DefaultLogsDir(cfg)
	dbPath := filepath.Join(logsDir, auditDBFileName)
	if act := s.getActivity(); act != nil {
		opsCount, logsCount = act.Stats()
		logsDir = act.Dir()
		dbPath = act.DBPath()
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"version":               s.version,
		"os":                    runtime.GOOS,
		"arch":                  runtime.GOARCH,
		"agent_id":              cfg.AgentID,
		"agent_name":            cfg.AgentName,
		"console_url":           cfg.ConsoleURL,
		"paired":                tokErr == nil,
		"sandbox_tier":          tier,
		"run_command_risk_tier": tier.DefaultRunCommandTier(),
		"config_path":           s.configPath,
		"logs_dir":              logsDir,
		"audit_db":              dbPath,
		"operations_count":      opsCount,
		"logs_count":            logsCount,
		"git_accounts_count":    len(s.gitStore.List()),
		"components": map[string]bool{
			"cli":               true,
			"electron_optional": true,
		},
	})
}

func (s *LocalAPIServer) handleGetConfig(w http.ResponseWriter, _ *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, cfg)
}

var errForbiddenConfigField = errors.New("agent: forbidden config field mutation")

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func mergeConfigPatch(base Config, patch map[string]json.RawMessage) (Config, error) {
	if raw, ok := patch["agent_id"]; ok {
		var agentID string
		if !isJSONNull(raw) {
			if err := json.Unmarshal(raw, &agentID); err != nil {
				return Config{}, fmt.Errorf("agent_id must be a string: %w", err)
			}
		}
		if agentID != base.AgentID {
			return Config{}, fmt.Errorf("%w: agent_id cannot be modified via ui-api", errForbiddenConfigField)
		}
	}
	if raw, ok := patch["token_file"]; ok {
		var tokenFile string
		if !isJSONNull(raw) {
			if err := json.Unmarshal(raw, &tokenFile); err != nil {
				return Config{}, fmt.Errorf("token_file must be a string: %w", err)
			}
		}
		if tokenFile != base.TokenFile {
			return Config{}, fmt.Errorf("%w: token_file cannot be modified via ui-api", errForbiddenConfigField)
		}
	}
	if raw, ok := patch["allow_unsandboxed_exec"]; ok {
		var allow bool
		if !isJSONNull(raw) {
			if err := json.Unmarshal(raw, &allow); err != nil {
				return Config{}, fmt.Errorf("allow_unsandboxed_exec must be a boolean: %w", err)
			}
		}
		if allow && !base.AllowUnsandboxed {
			return Config{}, fmt.Errorf("%w: allow_unsandboxed_exec cannot be enabled via ui-api", errForbiddenConfigField)
		}
	}

	baseBytes, err := json.Marshal(base)
	if err != nil {
		return Config{}, err
	}
	var mergedMap map[string]json.RawMessage
	if err := json.Unmarshal(baseBytes, &mergedMap); err != nil {
		return Config{}, err
	}
	nestedObjects := map[string]bool{
		"resources":    true,
		"logging":      true,
		"capabilities": true,
	}
	for k, v := range patch {
		if nestedObjects[k] {
			if isJSONNull(v) {
				continue
			}
			var subPatch map[string]json.RawMessage
			if err := json.Unmarshal(v, &subPatch); err != nil {
				return Config{}, fmt.Errorf("%s must be an object: %w", k, err)
			}
			subBase := make(map[string]json.RawMessage)
			if curRaw, exists := mergedMap[k]; exists && !isJSONNull(curRaw) {
				if err := json.Unmarshal(curRaw, &subBase); err != nil {
					return Config{}, err
				}
			}
			for sk, sv := range subPatch {
				subBase[sk] = sv
			}
			mergedSub, err := json.Marshal(subBase)
			if err != nil {
				return Config{}, err
			}
			mergedMap[k] = mergedSub
			continue
		}
		mergedMap[k] = v
	}
	outBytes, err := json.Marshal(mergedMap)
	if err != nil {
		return Config{}, err
	}
	var merged Config
	if err := json.Unmarshal(outBytes, &merged); err != nil {
		return Config{}, err
	}
	return merged, nil
}

func (s *LocalAPIServer) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var patch map[string]json.RawMessage
	if !decodeLocalJSON(w, r, &patch) {
		return
	}
	if patch == nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_config", "config payload must be a JSON object")
		return
	}
	s.cfgMu.Lock()
	cur, err := LoadConfig(s.configPath)
	if err != nil {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	cfg, err := mergeConfigPatch(cur, patch)
	if err != nil {
		s.cfgMu.Unlock()
		if errors.Is(err, errForbiddenConfigField) {
			httpx.WriteErrorJSON(w, http.StatusForbidden, "forbidden_field", err.Error())
			return
		}
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_config", err.Error())
		return
	}
	if err := ValidateConfig(cfg); err != nil {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_config", err.Error())
		return
	}
	if err := SaveConfig(s.configPath, cfg); err != nil {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_write_failed", err.Error())
		return
	}
	s.cfgMu.Unlock()
	if act := s.getActivity(); act != nil {
		if err := act.RecordOperation(OperationRecord{
			Event:   "config_update",
			AgentID: cfg.AgentID,
			Action:  "ui_api",
			Status:  "ok",
		}); err != nil {
			slog.Warn("agent: failed to record config_update audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusOK, cfg)
}

func (s *LocalAPIServer) handleCheckProject(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
	}
	if !decodeLocalJSON(w, r, &body) {
		return
	}
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	if err := ValidatePathWithinAllowedRoots(body.Path, cfg.AllowedRoots); err != nil {
		httpx.WriteErrorJSON(w, http.StatusForbidden, "outside_allowed_roots", err.Error())
		return
	}
	clean := filepath.Clean(strings.TrimSpace(body.Path))
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_directory", "path must be an existing directory")
		return
	}
	if err := ValidatePathWithinAllowedRoots(resolved, cfg.AllowedRoots); err != nil {
		httpx.WriteErrorJSON(w, http.StatusForbidden, "outside_allowed_roots", err.Error())
		return
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_directory", "path must be an existing directory")
		return
	}
	_, gitErr := os.Stat(filepath.Join(resolved, ".git"))
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"path":   resolved,
		"is_git": gitErr == nil,
		"alias":  filepath.Base(resolved),
	})
}

func (s *LocalAPIServer) handleListGit(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"accounts": s.gitStore.List()})
}

func (s *LocalAPIServer) handleAddGit(w http.ResponseWriter, r *http.Request) {
	var in AddGitAccountInput
	if !decodeLocalJSON(w, r, &in) {
		return
	}
	sum, err := s.gitStore.Add(in)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_git_account", err.Error())
		return
	}
	if act := s.getActivity(); act != nil {
		if err := act.RecordOperation(OperationRecord{
			Event:  "git_account_add",
			Action: string(sum.Provider),
			Status: "ok",
		}); err != nil {
			slog.Warn("agent: failed to record git_account_add audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusCreated, sum)
}

func (s *LocalAPIServer) handleVerifyGit(w http.ResponseWriter, r *http.Request) {
	sum, err := s.gitStore.Verify(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, ErrGitAccountNotFound) {
			httpx.WriteErrorJSON(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "verify_failed", err.Error())
		return
	}
	if act := s.getActivity(); act != nil {
		status := "ok"
		if sum.Status != "verified" {
			status = "error"
		}
		if err := act.RecordOperation(OperationRecord{
			Event:   "git_account_verify",
			Action:  string(sum.Provider),
			Status:  status,
			IsError: status == "error",
		}); err != nil {
			slog.Warn("agent: failed to record git_account_verify audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusOK, sum)
}

func (s *LocalAPIServer) handleDeleteGit(w http.ResponseWriter, r *http.Request) {
	if err := s.gitStore.Delete(r.PathValue("id")); err != nil {
		if errors.Is(err, ErrGitAccountNotFound) {
			httpx.WriteErrorJSON(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	if act := s.getActivity(); act != nil {
		if err := act.RecordOperation(OperationRecord{
			Event:  "git_account_delete",
			Status: "ok",
		}); err != nil {
			slog.Warn("agent: failed to record git_account_delete audit event", "error", err)
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func parseLimitParam(raw string, fallback int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 {
		return n
	}
	return fallback
}

func (s *LocalAPIServer) handleListOperations(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"operations": []OperationRecord{}, "total": 0, "path": "", "db_path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QueryOperations(OperationFilter{
		Limit:     parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		Tool:      q.Get("tool"),
		Status:    q.Get("status"),
		SessionID: q.Get("session_id"),
		Query:     q.Get("q"),
	})
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "operations_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"operations": items,
		"total":      total,
		"path":       act.OperationsPath(),
		"db_path":    act.DBPath(),
	})
}

func (s *LocalAPIServer) handleListSessions(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"sessions": []SessionRecord{}, "total": 0, "db_path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QuerySessions(SessionFilter{
		Limit:       parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		WorkspaceID: q.Get("workspace_id"),
		Repo:        q.Get("repo"),
		Status:      q.Get("status"),
	})
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "sessions_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"sessions": items, "total": total, "db_path": act.DBPath()})
}

func (s *LocalAPIServer) handleListCommands(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"commands": []CommandRunRecord{}, "total": 0, "db_path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QueryCommands(CommandFilter{
		Limit:       parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		SessionID:   q.Get("session_id"),
		WorkspaceID: q.Get("workspace_id"),
		Status:      q.Get("status"),
		Query:       q.Get("q"),
	})
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "commands_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"commands": items, "total": total, "db_path": act.DBPath()})
}

func (s *LocalAPIServer) handleListFileAccesses(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"files": []FileAccessRecord{}, "total": 0, "db_path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QueryFileAccesses(FileAccessFilter{
		Limit:       parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		SessionID:   q.Get("session_id"),
		WorkspaceID: q.Get("workspace_id"),
		Path:        q.Get("path"),
		AccessKind:  q.Get("kind"),
	})
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "files_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"files": items, "total": total, "db_path": act.DBPath()})
}

func (s *LocalAPIServer) handleListPullRequests(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"pull_requests": []PullRequestRecord{}, "total": 0, "db_path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QueryPullRequests(PRFilter{
		Limit:       parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		SessionID:   q.Get("session_id"),
		WorkspaceID: q.Get("workspace_id"),
		Repo:        q.Get("repo"),
		Status:      q.Get("status"),
	})
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "prs_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"pull_requests": items, "total": total, "db_path": act.DBPath()})
}

func (s *LocalAPIServer) handleClearOperations(w http.ResponseWriter, _ *http.Request) {
	if act := s.getActivity(); act != nil {
		if err := act.ClearOperations(); err != nil {
			httpx.WriteErrorJSON(w, http.StatusInternalServerError, "operations_clear_failed", err.Error())
			return
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *LocalAPIServer) handleListLogs(w http.ResponseWriter, r *http.Request) {
	act := s.getActivity()
	if act == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"logs": []LogEntry{}, "total": 0, "path": ""})
		return
	}
	q := r.URL.Query()
	items, total, err := act.QueryLogs(LogFilter{
		Limit: parseLimitParam(q.Get("limit"), defaultLogQueryLimit),
		Level: q.Get("level"),
		Query: q.Get("q"),
	})
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "logs_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"logs":  items,
		"total": total,
		"path":  act.LogPath(),
	})
}

func (s *LocalAPIServer) handleClearLogs(w http.ResponseWriter, _ *http.Request) {
	if act := s.getActivity(); act != nil {
		if err := act.ClearLogs(); err != nil {
			httpx.WriteErrorJSON(w, http.StatusInternalServerError, "logs_clear_failed", err.Error())
			return
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *LocalAPIServer) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	s.actMu.RLock()
	fn := s.onShutdown
	s.actMu.RUnlock()
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	if fn != nil {
		go fn()
	}
}
