package agent

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dervgen/graft-common/httpx"
)

// LocalPluginSummary exposes non-secret metadata and OAuth status for a configured local MCP plugin.
type LocalPluginSummary struct {
	ID          string             `json:"id"`
	Enabled     bool               `json:"enabled"`
	Transport   string             `json:"transport"`
	AuthMode    string             `json:"auth_mode"`
	MaxTier     string             `json:"max_tier"`
	URL         string             `json:"url,omitempty"`
	Command     string             `json:"command,omitempty"`
	PresetName  string             `json:"preset_name,omitempty"`
	Category    string             `json:"category,omitempty"`
	InstallHint string             `json:"install_hint,omitempty"`
	OAuthStatus *PluginOAuthStatus `json:"oauth_status,omitempty"`
}

func (s *LocalAPIServer) handleListPlugins(w http.ResponseWriter, _ *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	catalogDoc, err := LoadPluginCatalog()
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "catalog_read_failed", err.Error())
		return
	}
	presetByID := make(map[string]PluginPreset, len(catalogDoc.Presets))
	for _, p := range catalogDoc.Presets {
		presetByID[strings.ToLower(p.ID)] = p
	}
	store, _ := NewPluginOAuthStore(cfg.DataDir, nil)

	ids := make([]string, 0, len(cfg.Plugins))
	for id := range cfg.Plugins {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	plugins := make([]LocalPluginSummary, 0, len(ids))
	for _, id := range ids {
		pcfg := cfg.Plugins[id]
		tr, _ := NormalizePluginTransport(pcfg.Transport)
		authMode, _ := NormalizePluginAuthMode(pcfg.AuthMode)
		maxTier, _ := normalizeMaxTier(pcfg.MaxTier)
		item := LocalPluginSummary{
			ID:        id,
			Enabled:   pcfg.Enabled,
			Transport: tr,
			AuthMode:  authMode,
			MaxTier:   maxTier,
			URL:       pcfg.URL,
			Command:   pcfg.Command,
		}
		if preset, ok := presetByID[strings.ToLower(id)]; ok {
			item.PresetName = preset.Name
			item.Category = preset.Category
			item.InstallHint = preset.InstallHint
		}
		if authMode == PluginAuthOAuth2 && store != nil {
			if st, stErr := store.Status(id); stErr == nil {
				item.OAuthStatus = &st
			}
		}
		plugins = append(plugins, item)
	}

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"plugins": plugins,
		"catalog": catalogDoc.Presets,
	})
}

func (s *LocalAPIServer) recordPluginAudit(event, pluginID, action, status string) {
	act := s.getActivity()
	if act == nil {
		return
	}
	_ = act.RecordOperation(OperationRecord{
		Event:  event,
		Tool:   "plugin:" + pluginID,
		Action: action,
		Status: status,
	})
}

func (s *LocalAPIServer) tryBeginPluginOAuthLogin(pluginID string) bool {
	s.oauthLoginMu.Lock()
	defer s.oauthLoginMu.Unlock()
	if s.oauthLoginBusy == nil {
		s.oauthLoginBusy = make(map[string]bool)
	}
	if s.oauthLoginBusy[pluginID] {
		return false
	}
	s.oauthLoginBusy[pluginID] = true
	return true
}

func (s *LocalAPIServer) endPluginOAuthLogin(pluginID string) {
	s.oauthLoginMu.Lock()
	delete(s.oauthLoginBusy, pluginID)
	s.oauthLoginMu.Unlock()
}

func (s *LocalAPIServer) handleAddPluginPreset(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if err := ValidatePluginID(id); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_plugin_id", err.Error())
		return
	}
	preset, found, err := FindPluginPreset(id)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "catalog_read_failed", err.Error())
		return
	}
	if !found {
		httpx.WriteErrorJSON(w, http.StatusNotFound, "preset_not_found", "unknown plugin preset "+id)
		return
	}
	var body struct {
		AuthMode string `json:"auth_mode,omitempty"`
	}
	if !decodeOptionalLocalJSON(w, r, &body) {
		return
	}

	pcfg := BuildPluginConfigFromPreset(preset)
	if strings.TrimSpace(body.AuthMode) != "" {
		normAuth, err := NormalizePluginAuthMode(body.AuthMode)
		if err != nil {
			httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_auth_mode", err.Error())
			return
		}
		pcfg.AuthMode = normAuth
	}
	if err := ValidatePluginConfig(id, pcfg); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_plugin_config", err.Error())
		return
	}

	s.cfgMu.Lock()
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	if cfg.Plugins == nil {
		cfg.Plugins = make(map[string]PluginConfig)
	}
	if _, exists := cfg.Plugins[id]; exists {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusConflict, "plugin_exists", "plugin "+id+" is already configured")
		return
	}
	cfg.Plugins[id] = pcfg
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
	s.recordPluginAudit("plugin_update", id, "add", "ok")

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"id":     id,
		"plugin": pcfg,
	})
}

func (s *LocalAPIServer) handleTogglePlugin(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if err := ValidatePluginID(id); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_plugin_id", err.Error())
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeLocalJSON(w, r, &body) {
		return
	}

	s.cfgMu.Lock()
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	pcfg, ok := cfg.Plugins[id]
	if !ok {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusNotFound, "plugin_not_found", "plugin "+id+" is not configured")
		return
	}
	pcfg.Enabled = body.Enabled
	if err := ValidatePluginConfig(id, pcfg); err != nil {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_plugin_config", err.Error())
		return
	}
	cfg.Plugins[id] = pcfg
	if err := SaveConfig(s.configPath, cfg); err != nil {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_write_failed", err.Error())
		return
	}
	s.cfgMu.Unlock()
	actLabel := "disable"
	if pcfg.Enabled {
		actLabel = "enable"
	}
	s.recordPluginAudit("plugin_update", id, actLabel, "ok")

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"id":      id,
		"enabled": pcfg.Enabled,
	})
}

func (s *LocalAPIServer) handleLoginPluginOAuth(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if err := ValidatePluginID(id); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_plugin_id", err.Error())
		return
	}
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	pcfg, ok := cfg.Plugins[id]
	if !ok {
		httpx.WriteErrorJSON(w, http.StatusNotFound, "plugin_not_found", "plugin "+id+" is not configured")
		return
	}
	authMode, _ := NormalizePluginAuthMode(pcfg.AuthMode)
	if authMode != PluginAuthOAuth2 {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "oauth_not_configured", "plugin "+id+" does not use auth_mode=oauth2")
		return
	}
	if !s.tryBeginPluginOAuthLogin(id) {
		httpx.WriteErrorJSON(w, http.StatusConflict, "oauth_login_in_progress", "OAuth login is already in progress for plugin "+id)
		return
	}
	defer s.endPluginOAuthLogin(id)

	store, err := NewPluginOAuthStore(cfg.DataDir, nil)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "oauth_store_failed", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pluginOAuthDefaultTTL)
	defer cancel()
	if _, err := LoginPluginOAuth(ctx, store, id, pcfg, PluginOAuthLoginOptions{
		Timeout: pluginOAuthDefaultTTL,
	}); err != nil {
		s.recordPluginAudit("plugin_oauth", id, "login", "error")
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "oauth_login_failed", err.Error())
		return
	}
	st, err := store.Status(id)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "oauth_status_failed", err.Error())
		return
	}
	s.recordPluginAudit("plugin_oauth", id, "login", "ok")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"id":     id,
		"status": st,
	})
}

func (s *LocalAPIServer) handleLogoutPluginOAuth(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if err := ValidatePluginID(id); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_plugin_id", err.Error())
		return
	}
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	if _, ok := cfg.Plugins[id]; !ok {
		httpx.WriteErrorJSON(w, http.StatusNotFound, "plugin_not_found", "plugin "+id+" is not configured")
		return
	}
	store, err := NewPluginOAuthStore(cfg.DataDir, nil)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "oauth_store_failed", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := LogoutPluginOAuth(ctx, store, id, nil); err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "oauth_logout_failed", err.Error())
		return
	}
	s.recordPluginAudit("plugin_oauth", id, "logout", "ok")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"id": id,
	})
}

func (s *LocalAPIServer) handleRemovePlugin(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if err := ValidatePluginID(id); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_plugin_id", err.Error())
		return
	}
	s.cfgMu.Lock()
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_read_failed", err.Error())
		return
	}
	if _, ok := cfg.Plugins[id]; !ok {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusNotFound, "plugin_not_found", "plugin "+id+" is not configured")
		return
	}
	delete(cfg.Plugins, id)
	if err := SaveConfig(s.configPath, cfg); err != nil {
		s.cfgMu.Unlock()
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_write_failed", err.Error())
		return
	}
	dataDir := cfg.DataDir
	s.cfgMu.Unlock()

	if store, sErr := NewPluginOAuthStore(dataDir, nil); sErr == nil {
		_ = store.Delete(id)
	}
	s.recordPluginAudit("plugin_update", id, "remove", "ok")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"id": id,
	})
}
