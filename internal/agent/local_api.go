package agent

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dervgen/graft-client/internal/httpx"
)

// LocalAPIServer serves the loopback-only authenticated HTTP API consumed by the
// Electron desktop configuration UI (memory limits, directory access, GitHub/GitLab).
type LocalAPIServer struct {
	configPath string
	token      string
	version    string
	hasBwrap   bool
	gitStore   *GitHostStore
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
	cfg, _ := LoadConfig(s.configPath)
	_, tokErr := LoadToken(cfg.TokenFile)
	tier := DetectDefaultSandboxTier(cfg.AllowUnsandboxed, s.hasBwrap)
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
		"git_accounts_count":    len(s.gitStore.List()),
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

func (s *LocalAPIServer) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var cfg Config
	if !decodeLocalJSON(w, r, &cfg) {
		return
	}
	if err := ValidateConfig(cfg); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_config", err.Error())
		return
	}
	if err := SaveConfig(s.configPath, cfg); err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_write_failed", err.Error())
		return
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
	info, err := os.Stat(clean)
	if err != nil || !info.IsDir() {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_directory", "path must be an existing directory")
		return
	}
	_, gitErr := os.Stat(filepath.Join(clean, ".git"))
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"path":   clean,
		"is_git": gitErr == nil,
		"alias":  filepath.Base(clean),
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
	httpx.WriteJSON(w, http.StatusCreated, sum)
}

func (s *LocalAPIServer) handleVerifyGit(w http.ResponseWriter, r *http.Request) {
	sum, err := s.gitStore.Verify(r.Context(), r.PathValue("id"))
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, sum)
}

func (s *LocalAPIServer) handleDeleteGit(w http.ResponseWriter, r *http.Request) {
	if err := s.gitStore.Delete(r.PathValue("id")); err != nil {
		httpx.WriteErrorJSON(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
