package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/solum/core/httpx"
)

func (s *LocalAPIServer) handleGetConfig(w http.ResponseWriter, _ *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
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

	for k, raw := range patch {
		if strings.EqualFold(k, "allow_remote_view") {
			if !isJSONNull(raw) {
				var v bool
				if err := json.Unmarshal(raw, &v); err != nil {
					return Config{}, fmt.Errorf("allow_remote_view must be a boolean: %w", err)
				}
			}
			continue
		}
		if strings.EqualFold(k, "auto_start") {
			if isJSONNull(raw) {
				return Config{}, errors.New("auto_start must be a boolean (not null)")
			}
			var v bool
			if err := json.Unmarshal(raw, &v); err != nil {
				return Config{}, fmt.Errorf("auto_start must be a boolean: %w", err)
			}
			continue
		}
		if !strings.EqualFold(k, "auto_update") {
			continue
		}
		if isJSONNull(raw) {
			if base.AutoUpdate != nil && strings.TrimSpace(base.AutoUpdate.ManifestURL) != "" {
				return Config{}, fmt.Errorf("%w: auto_update.manifest_url cannot be cleared via ui-api", errForbiddenConfigField)
			}
			continue
		}
		var auPatch map[string]json.RawMessage
		if err := json.Unmarshal(raw, &auPatch); err != nil {
			return Config{}, fmt.Errorf("auto_update must be an object: %w", err)
		}
		for ak, mRaw := range auPatch {
			if !strings.EqualFold(ak, "manifest_url") {
				continue
			}
			var nextURL string
			if !isJSONNull(mRaw) {
				if err := json.Unmarshal(mRaw, &nextURL); err != nil {
					return Config{}, fmt.Errorf("auto_update.manifest_url must be a string: %w", err)
				}
			}
			prevURL := ""
			if base.AutoUpdate != nil {
				prevURL = strings.TrimSpace(base.AutoUpdate.ManifestURL)
			}
			if strings.TrimSpace(nextURL) != prevURL {
				return Config{}, fmt.Errorf("%w: auto_update.manifest_url cannot be modified via ui-api", errForbiddenConfigField)
			}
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
		"auto_update":  true,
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
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", "config payload must be a JSON object")
		return
	}
	saveFn := s.saveConfig
	if saveFn == nil {
		saveFn = SaveConfig
	}
	s.cfgMu.Lock()
	cur, err := LoadConfig(s.configPath)
	if err != nil {
		s.cfgMu.Unlock()
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	cfg, err := mergeConfigPatch(cur, patch)
	if err != nil {
		s.cfgMu.Unlock()
		if errors.Is(err, errForbiddenConfigField) {
			writeLocalAPIError(w, http.StatusForbidden, "forbidden_field", err.Error())
			return
		}
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", err.Error())
		return
	}
	if err := ValidateConfig(cfg); err != nil {
		s.cfgMu.Unlock()
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", err.Error())
		return
	}
	if cfg.AutoStart != cur.AutoStart {
		prevAutoStart := cur.AutoStart
		wantAutoStart := cfg.AutoStart
		s.actMu.RLock()
		svcMgr := s.serviceMgr
		svcCfg := s.serviceCfg
		s.actMu.RUnlock()
		s.cfgMu.Unlock()

		if svcMgr == nil {
			writeLocalAPIError(w, http.StatusNotImplemented, "auto_start_unavailable", "auto_start management requires `graft-agent daemon` or `graft-agent ui-api`")
			return
		}
		if strings.TrimSpace(svcCfg.ConfigPath) == "" {
			if absCfg, aErr := filepath.Abs(s.configPath); aErr == nil {
				svcCfg.ConfigPath = absCfg
			} else {
				svcCfg.ConfigPath = s.configPath
			}
		}

		s.autoStartMu.Lock()
		defer s.autoStartMu.Unlock()

		svcCtx, svcCancel := context.WithTimeout(r.Context(), 15*time.Second)
		_, svcErr := ReconcileAutoStart(svcCtx, svcMgr, svcCfg, wantAutoStart)
		svcCancel()
		if svcErr != nil {
			writeLocalAPIError(w, http.StatusInternalServerError, "auto_start_failed", svcErr.Error())
			return
		}
		rollbackAutoStart := func(target bool) {
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer rbCancel()
			if _, rbErr := ReconcileAutoStart(rbCtx, svcMgr, svcCfg, target); rbErr != nil {
				slog.Warn("agent: failed to roll back auto_start after config save failure", "target", target, "error", rbErr)
			}
		}

		s.cfgMu.Lock()
		latest, lErr := LoadConfig(s.configPath)
		if lErr != nil {
			s.cfgMu.Unlock()
			rollbackAutoStart(prevAutoStart)
			writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", lErr.Error())
			return
		}
		cfg, err = mergeConfigPatch(latest, patch)
		if err != nil {
			s.cfgMu.Unlock()
			rollbackAutoStart(latest.AutoStart)
			if errors.Is(err, errForbiddenConfigField) {
				writeLocalAPIError(w, http.StatusForbidden, "forbidden_field", err.Error())
				return
			}
			writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", err.Error())
			return
		}
		if err := ValidateConfig(cfg); err != nil {
			s.cfgMu.Unlock()
			rollbackAutoStart(latest.AutoStart)
			writeLocalAPIError(w, http.StatusBadRequest, "invalid_config", err.Error())
			return
		}
		if err := saveFn(s.configPath, cfg); err != nil {
			s.cfgMu.Unlock()
			rollbackAutoStart(latest.AutoStart)
			writeLocalAPIError(w, http.StatusInternalServerError, "config_write_failed", err.Error())
			return
		}
	} else {
		if err := saveFn(s.configPath, cfg); err != nil {
			s.cfgMu.Unlock()
			writeLocalAPIError(w, http.StatusInternalServerError, "config_write_failed", err.Error())
			return
		}
	}
	act := s.getActivity()
	if act != nil {
		// Apply logging config while cfgMu is held so concurrent PUTs cannot regress retention settings.
		act.UpdateLoggingConfig(cfg.Logging)
	}
	allowRemoteView := cfg.RemoteViewEnabled()
	s.cfgMu.Unlock()
	if r := s.activeRunner(); r != nil {
		r.SetRemoteViewEnabled(allowRemoteView)
	}
	if dc := s.getDaemon(); dc != nil {
		dc.UpdateConfig(cfg)
	}
	if act != nil {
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
		writeLocalAPIError(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	if err := ValidatePathWithinAllowedRoots(body.Path, cfg.AllowedRoots); err != nil {
		writeLocalAPIError(w, http.StatusForbidden, "outside_allowed_roots", err.Error())
		return
	}
	clean := filepath.Clean(strings.TrimSpace(body.Path))
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_directory", "path must be an existing directory")
		return
	}
	if err := ValidatePathWithinAllowedRoots(resolved, cfg.AllowedRoots); err != nil {
		writeLocalAPIError(w, http.StatusForbidden, "outside_allowed_roots", err.Error())
		return
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		writeLocalAPIError(w, http.StatusBadRequest, "invalid_directory", "path must be an existing directory")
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
