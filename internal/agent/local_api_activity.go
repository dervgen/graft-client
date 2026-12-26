package agent

import (
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/httpx"
)

func (s *LocalAPIServer) handleIncidents(w http.ResponseWriter, r *http.Request) {
	limit := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	if inc := s.getIncidents(); inc != nil {
		items := inc.List(limit)
		if items == nil {
			items = []protocol.AgentIncident{}
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"incidents": items})
		return
	}
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_error", err.Error())
		return
	}
	stateDir := filepath.Join(cfg.DataDir, "state")
	items := ReadIncidentRing(filepath.Join(stateDir, incidentFallbackFileName), limit)
	if items == nil {
		items = []protocol.AgentIncident{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"incidents": items})
}

func (s *LocalAPIServer) handleNetcheck(w http.ResponseWriter, r *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	tok, _ := LoadToken(cfg.TokenFile)
	if dc := s.getDaemon(); dc != nil {
		if dr := dc.Runner(); dr != nil {
			if live := dr.getToken(); live != "" {
				tok = live
			}
		}
	}
	tier := DetectDefaultSandboxTier(cfg.AllowUnsandboxed, s.hasBwrap)
	rep := RunNetcheck(r.Context(), NetcheckOptions{
		ConsoleURL:    cfg.ConsoleURL,
		Token:         tok,
		ClientVersion: s.version,
		SandboxTier:   tier,
	})
	httpx.WriteJSON(w, http.StatusOK, rep)
}

func (s *LocalAPIServer) handleBugreport(w http.ResponseWriter, r *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	tok, _ := LoadToken(cfg.TokenFile)
	extraSecrets := []string{tok}
	if s.gitStore != nil {
		extraSecrets = append(extraSecrets, s.gitStore.SecretsForRedaction()...)
	}
	tier := DetectDefaultSandboxTier(cfg.AllowUnsandboxed, s.hasBwrap)
	var warnings []string
	var nc *NetcheckReport
	deps := make(map[string]any)
	var liveRunner *Runner
	if dc := s.getDaemon(); dc != nil {
		warnings = dc.Snapshot().HealthWarnings
		liveRunner = dc.Runner()
	} else if tm := s.getTunnel(); tm != nil {
		tm.mu.Lock()
		liveRunner = tm.runner
		tm.mu.Unlock()
	}
	if liveRunner != nil {
		if liveTok := liveRunner.getToken(); liveTok != "" && liveTok != tok {
			extraSecrets = append(extraSecrets, liveTok)
		}
		if dt := liveRunner.Dependencies(); dt != nil {
			for k, v := range dt.Snapshot() {
				deps[k] = v
			}
		}
	}
	if r.URL.Query().Get("netcheck") != "0" && strings.TrimSpace(cfg.ConsoleURL) != "" {
		rep := RunNetcheck(r.Context(), NetcheckOptions{
			ConsoleURL:    cfg.ConsoleURL,
			Token:         tok,
			ClientVersion: s.version,
			SandboxTier:   tier,
		})
		nc = &rep
		warnings = protocol.SanitizeHealthCodes(append(warnings, rep.Warnings...))
		if _, exists := deps[toolspec.DomainConsoleHTTP]; !exists {
			status := "ok"
			if !rep.Healthz.OK {
				status = "down"
			} else if !rep.Meta.OK || !rep.SSE.OK {
				status = "degraded"
			}
			deps[toolspec.DomainConsoleHTTP] = map[string]any{
				"status":     status,
				"healthz_ok": rep.Healthz.OK,
				"meta_ok":    rep.Meta.OK,
				"sse_ok":     rep.SSE.OK,
			}
		}
	}
	var recent []OperationRecord
	logsDir := DefaultLogsDir(cfg)
	if act := s.getActivity(); act != nil {
		if recs, _, qErr := act.QueryOperations(OperationFilter{Limit: 20}); qErr == nil {
			recent = recs
		}
		logsDir = act.Dir()
	}
	var incidentsPath string
	if strings.TrimSpace(cfg.DataDir) != "" {
		incidentsPath = filepath.Join(cfg.DataDir, "state", incidentFallbackFileName)
	}
	res, err := GenerateBugreport(BugreportInput{
		Config:        cfg,
		ClientVersion: s.version,
		SandboxTier:   string(tier),
		Netcheck:      nc,
		Warnings:      warnings,
		RecentCalls:   recent,
		LogPath:       filepath.Join(logsDir, "agent.log"),
		IncidentsPath: incidentsPath,
		Dependencies:  deps,
		ExtraSecrets:  extraSecrets,
	})
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "bugreport_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{
		"report_id": res.ReportID,
		"content":   res.Content,
	})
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
		Limit:             parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		Tool:              q.Get("tool"),
		Status:            q.Get("status"),
		SessionID:         q.Get("session_id"),
		ClientSessionID:   q.Get("client_session_id"),
		ParentSessionID:   q.Get("parent_session_id"),
		SubAgentID:        q.Get("sub_agent_id"),
		SubAgentRole:      q.Get("sub_agent_role"),
		AttributionSource: q.Get("attribution_source"),
		Query:             q.Get("q"),
	})
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "operations_read_failed", err.Error())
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
		Limit:             parseLimitParam(q.Get("limit"), defaultOpsQueryLimit),
		WorkspaceID:       q.Get("workspace_id"),
		Repo:              q.Get("repo"),
		Status:            q.Get("status"),
		ClientSessionID:   q.Get("client_session_id"),
		ParentSessionID:   q.Get("parent_session_id"),
		SubAgentID:        q.Get("sub_agent_id"),
		SubAgentRole:      q.Get("sub_agent_role"),
		AttributionSource: q.Get("attribution_source"),
	})
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "sessions_read_failed", err.Error())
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
		writeLocalAPIError(w, http.StatusInternalServerError, "commands_read_failed", err.Error())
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
		writeLocalAPIError(w, http.StatusInternalServerError, "files_read_failed", err.Error())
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
		writeLocalAPIError(w, http.StatusInternalServerError, "prs_read_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"pull_requests": items, "total": total, "db_path": act.DBPath()})
}

func (s *LocalAPIServer) handleClearOperations(w http.ResponseWriter, _ *http.Request) {
	if act := s.getActivity(); act != nil {
		if err := act.ClearOperations(); err != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "operations_clear_failed", err.Error())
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
		writeLocalAPIError(w, http.StatusInternalServerError, "logs_read_failed", err.Error())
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
			writeLocalAPIError(w, http.StatusInternalServerError, "logs_clear_failed", err.Error())
			return
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
