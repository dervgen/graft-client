package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

// PluginLifecycleManager executes live `/mcp/v1` plugin_manage operations
// (catalog, list, install, uninstall, enable, disable) against local agent.json
// and PluginHost with zero-restart hot reload and immediate heartbeat notification.
type PluginLifecycleManager struct {
	PluginHost       *PluginHost
	Logger           *slog.Logger
	WithConfigLock   func(fn func())
	OnPluginsChanged func(cfg Config)
	RecordAudit      func(action, pluginID, status string)
	ConfigPath       string
	mu               sync.Mutex
}

func (m *PluginLifecycleManager) withLock(fn func()) {
	if m.WithConfigLock != nil {
		m.WithConfigLock(fn)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	fn()
}

func (m *PluginLifecycleManager) configPath() string {
	if strings.TrimSpace(m.ConfigPath) != "" {
		return m.ConfigPath
	}
	return DefaultConfigPath()
}

func (m *PluginLifecycleManager) recordAudit(action, pluginID, status string) {
	if m != nil && m.RecordAudit != nil {
		m.RecordAudit(action, pluginID, status)
	}
}

//nolint:unparam // isErr allows uniform success/error envelope encoding
func pluginManageJSON(payload any, action string, isErr bool, errCode protocol.ErrorCode) protocol.CallResult {
	raw, _ := json.MarshalIndent(payload, "", "  ")
	code := string(errCode)
	if code == "" {
		if isErr {
			code = string(toolspec.ErrCodeInvalidParams)
		} else {
			code = string(toolspec.ErrCodeOK)
		}
	}
	outcome := "ok"
	if isErr {
		outcome = "tool_is_error"
		if errCode == protocol.ErrCodeAgentDenied {
			outcome = "denied"
		}
	}
	return protocol.CallResult{
		Text:      string(raw),
		IsError:   isErr,
		ErrorCode: errCode,
		Telemetry: protocol.CallTelemetry{
			Engine:    "plugin_lifecycle",
			Action:    "plugin_manage:" + action,
			ErrorCode: code,
			Outcome:   outcome,
		},
	}
}

func pluginManageError(action string, errCode protocol.ErrorCode, msg string) protocol.CallResult {
	outcome := "tool_is_error"
	if errCode == protocol.ErrCodeAgentDenied {
		outcome = "denied"
	}
	return protocol.CallResult{
		Text:      fmt.Sprintf("%s: %s", errCode, msg),
		IsError:   true,
		ErrorCode: errCode,
		Telemetry: protocol.CallTelemetry{
			Engine:    "plugin_lifecycle",
			Action:    "plugin_manage:" + action,
			ErrorCode: string(errCode),
			Outcome:   outcome,
		},
	}
}

// Execute handles a routed `plugin_manage` MCP call on graft-agent.
func (m *PluginLifecycleManager) Execute(ctx context.Context, args map[string]any, callerMode workspace.PermissionMode) protocol.CallResult {
	if m == nil {
		return pluginManageError("unknown", protocol.ErrorCode(toolspec.ErrCodeInternal), "plugin lifecycle manager is unavailable")
	}
	action := strings.ToLower(strings.TrimSpace(pmStringArg(args, "action")))
	if action == "" {
		return pluginManageError("unknown", protocol.ErrorCode(toolspec.ErrCodeInvalidParams), "parameter \"action\" is required (catalog, list, install, uninstall, enable, disable)")
	}
	switch action {
	case "catalog":
		if !callerMode.Allows(workspace.ModeRead) {
			return pluginManageError(action, protocol.ErrCodeAgentDenied, "read permission is required")
		}
		return m.handleCatalog(args)
	case "list":
		if !callerMode.Allows(workspace.ModeRead) {
			return pluginManageError(action, protocol.ErrCodeAgentDenied, "read permission is required")
		}
		return m.handleList()
	case "install":
		if !callerMode.Allows(workspace.ModeWrite) {
			return pluginManageError(action, protocol.ErrCodeAgentDenied, "write permission is required to install plugins")
		}
		return m.handleInstall(ctx, args)
	case "enable":
		if !callerMode.Allows(workspace.ModeWrite) {
			return pluginManageError(action, protocol.ErrCodeAgentDenied, "write permission is required to enable plugins")
		}
		return m.handleToggle(ctx, args, true)
	case "disable":
		if !callerMode.Allows(workspace.ModeWrite) {
			return pluginManageError(action, protocol.ErrCodeAgentDenied, "write permission is required to disable plugins")
		}
		return m.handleToggle(ctx, args, false)
	case "uninstall", "remove":
		if !callerMode.Allows(workspace.ModeWrite) {
			return pluginManageError("uninstall", protocol.ErrCodeAgentDenied, "write permission is required to uninstall plugins")
		}
		return m.handleUninstall(args)
	default:
		return pluginManageError(action, protocol.ErrorCode(toolspec.ErrCodeInvalidParams), fmt.Sprintf("unsupported plugin_manage action %q (expected catalog, list, install, uninstall, enable, or disable)", action))
	}
}

func (m *PluginLifecycleManager) runningSet() map[string]bool {
	out := make(map[string]bool)
	if m.PluginHost == nil {
		return out
	}
	for _, id := range m.PluginHost.EnabledNames() {
		out[strings.ToLower(id)] = true
	}
	return out
}

func (m *PluginLifecycleManager) toolsByPlugin() map[string][]string {
	out := make(map[string][]string)
	if m.PluginHost == nil {
		return out
	}
	for _, t := range m.PluginHost.ToolsSummary() {
		pid := strings.ToLower(t.Plugin)
		out[pid] = append(out[pid], t.Name)
	}
	for pid := range out {
		slices.Sort(out[pid])
	}
	return out
}

func (m *PluginLifecycleManager) handleCatalog(args map[string]any) protocol.CallResult {
	doc, err := LoadPluginCatalog()
	if err != nil {
		return pluginManageError("catalog", protocol.ErrorCode(toolspec.ErrCodeInternal), err.Error())
	}
	var installed map[string]PluginConfig
	if cfg, lErr := LoadConfig(m.configPath()); lErr == nil {
		installed = cfg.Plugins
	}
	running := m.runningSet()

	categoryFilter := strings.ToLower(strings.TrimSpace(pmStringArg(args, "category")))
	queryFilter := strings.ToLower(strings.TrimSpace(pmStringArg(args, "query")))
	allowedSet := pmStringSetArg(args, "_allowed_presets")

	items := make([]map[string]any, 0, len(doc.Presets))
	for _, p := range doc.Presets {
		if categoryFilter != "" && strings.ToLower(p.Category) != categoryFilter {
			continue
		}
		if queryFilter != "" {
			haystack := strings.ToLower(p.ID + " " + p.Name + " " + p.Category + " " + p.Description)
			if !strings.Contains(haystack, queryFilter) {
				continue
			}
		}
		lid := strings.ToLower(p.ID)
		pcfg, isInstalled := installed[lid]
		if !isInstalled {
			pcfg, isInstalled = installed[p.ID]
		}
		entry := map[string]any{
			"id":               p.ID,
			"name":             p.Name,
			"category":         p.Category,
			"verified_level":   p.VerifiedLevel,
			"transport":        p.Transport,
			"default_max_tier": p.DefaultMaxTier,
			"description":      p.Description,
			"install_hint":     p.InstallHint,
			"installed":        isInstalled,
			"enabled":          isInstalled && pcfg.Enabled,
			"running":          running[lid],
		}
		if len(p.AllowedEnvKeys) > 0 {
			entry["allowed_env_keys"] = p.AllowedEnvKeys
		}
		if len(p.SecretEnv) > 0 {
			entry["secret_env_keys"] = slices.Sorted(maps.Keys(p.SecretEnv))
		}
		if len(p.SecretHeaderEnv) > 0 {
			hdrEnvKeys := make([]string, 0, len(p.SecretHeaderEnv))
			for _, hostKey := range p.SecretHeaderEnv {
				if hk := strings.TrimSpace(hostKey); hk != "" && !slices.Contains(hdrEnvKeys, hk) {
					hdrEnvKeys = append(hdrEnvKeys, hk)
				}
			}
			slices.Sort(hdrEnvKeys)
			if len(hdrEnvKeys) > 0 {
				entry["secret_header_env_keys"] = hdrEnvKeys
			}
		}
		if p.AuthMode != "" {
			entry["auth_mode"] = p.AuthMode
		}
		if len(allowedSet) > 0 {
			_, ok := allowedSet[lid]
			entry["allowed_on_endpoint"] = ok
		}
		items = append(items, entry)
	}
	return pluginManageJSON(map[string]any{
		"count":   len(items),
		"presets": items,
	}, "catalog", false, "")
}

func (m *PluginLifecycleManager) handleList() protocol.CallResult {
	var cfg Config
	var loadErr error
	m.withLock(func() {
		cfg, loadErr = LoadConfig(m.configPath())
	})
	if loadErr != nil {
		return pluginManageError("list", protocol.ErrorCode(toolspec.ErrCodeInternal), fmt.Sprintf("load agent config: %v", loadErr))
	}
	doc, _ := LoadPluginCatalog()
	presetByID := make(map[string]PluginPreset, len(doc.Presets))
	for _, p := range doc.Presets {
		presetByID[strings.ToLower(p.ID)] = p
	}
	running := m.runningSet()
	toolsMap := m.toolsByPlugin()

	ids := make([]string, 0, len(cfg.Plugins))
	for id := range cfg.Plugins {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	plugins := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		pcfg := cfg.Plugins[id]
		tr, _ := NormalizePluginTransport(pcfg.Transport)
		tier, _ := normalizeMaxTier(pcfg.MaxTier)
		lid := strings.ToLower(id)
		item := map[string]any{
			"id":        id,
			"enabled":   pcfg.Enabled,
			"running":   running[lid],
			"transport": tr,
			"max_tier":  tier,
			"tools":     toolsMap[lid],
		}
		if p, ok := presetByID[lid]; ok {
			item["name"] = p.Name
			item["category"] = p.Category
			item["verified_level"] = p.VerifiedLevel
			item["install_hint"] = p.InstallHint
		}
		if lid == playwrightPluginID {
			item["readiness"] = ProbePlaywrightReadiness(cfg.DataDir, pcfg)
		}
		plugins = append(plugins, item)
	}
	return pluginManageJSON(map[string]any{
		"count":         len(plugins),
		"catalog_count": len(doc.Presets),
		"plugins":       plugins,
	}, "list", false, "")
}

func (m *PluginLifecycleManager) handleInstall(ctx context.Context, args map[string]any) protocol.CallResult {
	id := strings.ToLower(strings.TrimSpace(pmStringArg(args, "plugin_id")))
	if err := ValidatePluginID(id); err != nil {
		return pluginManageError("install", protocol.ErrorCode(toolspec.ErrCodeInvalidParams), err.Error())
	}
	preset, found, err := FindPluginPreset(id)
	if err != nil {
		return pluginManageError("install", protocol.ErrorCode(toolspec.ErrCodeInternal), err.Error())
	}
	if !found {
		return pluginManageError("install", protocol.ErrCodeAgentDenied, fmt.Sprintf("plugin %q is not in the curated catalog; arbitrary custom commands cannot be installed via MCP", id))
	}

	pcfg := BuildPluginConfigFromPreset(preset)
	enable := pmBoolArg(args, "enable", false)
	pcfg.Enabled = enable

	// For bundled colab and gcp plugins, bind --config to the agent's active config path so
	// plugin-serve opens the same DataDir (remoterun vault, cloud-templates.json, SQLite agent.db).
	if (preset.ID == "colab" || preset.ID == "gcp") && preset.VerifiedLevel == "bundled" && strings.TrimSpace(m.ConfigPath) != "" && !strings.ContainsAny(m.ConfigPath, "\x00\r\n") {
		pcfg.Args = append(slices.Clone(pcfg.Args), "--config", m.ConfigPath)
	}

	// Non-escalating max_tier override: never raise above preset's DefaultMaxTier or "B".
	if rawTier := strings.ToUpper(strings.TrimSpace(pmStringArg(args, "max_tier"))); rawTier != "" {
		normTier, tErr := normalizeMaxTier(rawTier)
		if tErr != nil {
			return pluginManageError("install", protocol.ErrorCode(toolspec.ErrCodeInvalidParams), tErr.Error())
		}
		presetCeiling := "B"
		if preset.DefaultMaxTier != "" {
			if pt, err := normalizeMaxTier(preset.DefaultMaxTier); err == nil && riskTierRank(pt) < riskTierRank(presetCeiling) {
				presetCeiling = pt
			}
		}
		if riskTierRank(normTier) > riskTierRank(presetCeiling) {
			return pluginManageError("install", protocol.ErrCodeAgentDenied, fmt.Sprintf("cannot raise max_tier to %q above curated ceiling %q via plugin_manage", normTier, presetCeiling))
		}
		pcfg.MaxTier = normTier
	} else if riskTierRank(pcfg.MaxTier) > riskTierRank("B") {
		pcfg.MaxTier = "B"
	}

	if dbPath := strings.TrimSpace(pmStringArg(args, "db_path")); dbPath != "" {
		if strings.ContainsAny(dbPath, "\x00\r\n") {
			return pluginManageError("install", protocol.ErrorCode(toolspec.ErrCodeInvalidParams), "db_path contains invalid control characters")
		}
		for i, a := range pcfg.Args {
			if a == "<path-to-db>" {
				pcfg.Args[i] = dbPath
			}
		}
	}

	if rawEnv, ok := args["env"].(map[string]any); ok && len(rawEnv) > 0 {
		if pcfg.Env == nil {
			pcfg.Env = make(map[string]string, len(rawEnv))
		}
		allowedEnv := make(map[string]bool, len(preset.AllowedEnvKeys))
		for _, k := range preset.AllowedEnvKeys {
			allowedEnv[strings.ToUpper(strings.TrimSpace(k))] = true
		}
		for k, rv := range rawEnv {
			v, ok := rv.(string)
			if !ok {
				return pluginManageError("install", protocol.ErrorCode(toolspec.ErrCodeInvalidParams), fmt.Sprintf("env[%q] must be a string", k))
			}
			if !allowedEnv[strings.ToUpper(strings.TrimSpace(k))] {
				return pluginManageError("install", protocol.ErrCodeAgentDenied, fmt.Sprintf("env key %q is not in preset %q allowed_env_keys", k, preset.ID))
			}
			if err := validatePluginEnvOverride(k, v); err != nil {
				return pluginManageError("install", protocol.ErrCodeAgentDenied, err.Error())
			}
			if err := configspec.ValidateNoSecrets(map[string]any{k: v}); err != nil {
				return pluginManageError("install", protocol.ErrorCode(toolspec.ErrCodeSecretPolicyBlocked), "plaintext secrets are forbidden in plugin env: "+err.Error())
			}
			pcfg.Env[strings.TrimSpace(k)] = v
		}
	}

	if rawAuth := strings.TrimSpace(pmStringArg(args, "auth_mode")); rawAuth != "" {
		normAuth, aErr := NormalizePluginAuthMode(rawAuth)
		if aErr != nil {
			return pluginManageError("install", protocol.ErrorCode(toolspec.ErrCodeInvalidParams), aErr.Error())
		}
		pcfg.AuthMode = normAuth
	}

	if err := ValidatePluginConfig(id, pcfg); err != nil {
		return pluginManageError("install", protocol.ErrorCode(toolspec.ErrCodeInvalidParams), err.Error())
	}

	var updatedCfg Config
	var saveErr error
	var alreadyInstalled bool
	m.withLock(func() {
		cfg, lErr := LoadConfig(m.configPath())
		if lErr != nil {
			saveErr = lErr
			return
		}
		if cfg.Plugins == nil {
			cfg.Plugins = make(map[string]PluginConfig)
		}
		if _, exists := cfg.Plugins[id]; exists {
			alreadyInstalled = true
			return
		}
		if id == playwrightPluginID && preset.VerifiedLevel == "bundled" {
			entryPath, mErr := MaterializeBundledPlaywright(cfg.DataDir)
			if mErr != nil {
				saveErr = mErr
				return
			}
			pcfg.Args = []string{entryPath}
			if m.PluginHost != nil {
				m.PluginHost.SetDataDir(cfg.DataDir)
			}
		}
		cfg.Plugins[id] = pcfg
		if vErr := ValidateConfig(cfg); vErr != nil {
			saveErr = vErr
			return
		}
		if wErr := SaveConfig(m.configPath(), cfg); wErr != nil {
			saveErr = wErr
			return
		}
		updatedCfg = cfg
	})
	if alreadyInstalled {
		return pluginManageError("install", protocol.ErrorCode(toolspec.ErrCodeInvalidParams), fmt.Sprintf("plugin %q is already installed; use action='enable' or 'disable' to manage it", id))
	}
	if saveErr != nil {
		m.recordAudit("install", id, "error")
		return pluginManageError("install", protocol.ErrorCode(toolspec.ErrCodeInternal), fmt.Sprintf("save agent config: %v", saveErr))
	}

	started := false
	var startErrMsg string
	var exposedTools []string
	if enable && m.PluginHost != nil {
		descs, sErr := m.PluginHost.Start(ctx, id, pcfg)
		if sErr != nil {
			startErrMsg = sErr.Error()
		} else {
			started = true
			for _, d := range descs {
				exposedTools = append(exposedTools, d.Name)
			}
			slices.Sort(exposedTools)
		}
	}
	if m.OnPluginsChanged != nil {
		m.OnPluginsChanged(updatedCfg)
	}
	m.recordAudit("install", id, "ok")

	resp := map[string]any{
		"ok":           true,
		"action":       "install",
		"plugin_id":    id,
		"name":         preset.Name,
		"installed":    true,
		"enabled":      enable,
		"started":      started,
		"tools":        exposedTools,
		"install_hint": preset.InstallHint,
	}
	if startErrMsg != "" {
		resp["start_error"] = startErrMsg
	}
	if id == playwrightPluginID {
		resp["readiness"] = ProbePlaywrightReadiness(updatedCfg.DataDir, pcfg)
	}
	return pluginManageJSON(resp, "install", false, "")
}

func (m *PluginLifecycleManager) handleToggle(ctx context.Context, args map[string]any, enable bool) protocol.CallResult {
	act := "disable"
	if enable {
		act = "enable"
	}
	id := strings.ToLower(strings.TrimSpace(pmStringArg(args, "plugin_id")))
	if err := ValidatePluginID(id); err != nil {
		return pluginManageError(act, protocol.ErrorCode(toolspec.ErrCodeInvalidParams), err.Error())
	}
	if enable {
		if _, found, err := FindPluginPreset(id); err != nil {
			return pluginManageError(act, protocol.ErrorCode(toolspec.ErrCodeInternal), err.Error())
		} else if !found {
			return pluginManageError(act, protocol.ErrCodeAgentDenied, fmt.Sprintf("plugin %q is not in the curated catalog and cannot be enabled via MCP", id))
		}
	}

	var updatedCfg Config
	var pcfg PluginConfig
	var notFound bool
	var saveErr error
	m.withLock(func() {
		cfg, lErr := LoadConfig(m.configPath())
		if lErr != nil {
			saveErr = lErr
			return
		}
		cur, ok := cfg.Plugins[id]
		if !ok {
			notFound = true
			return
		}
		cur.Enabled = enable
		if enable && riskTierRank(cur.MaxTier) > riskTierRank("B") {
			cur.MaxTier = "B"
		}
		if vErr := ValidatePluginConfig(id, cur); vErr != nil {
			saveErr = vErr
			return
		}
		cfg.Plugins[id] = cur
		if wErr := SaveConfig(m.configPath(), cfg); wErr != nil {
			saveErr = wErr
			return
		}
		pcfg = cur
		updatedCfg = cfg
	})
	if notFound {
		return pluginManageError(act, protocol.ErrorCode(toolspec.ErrCodeNotFound), fmt.Sprintf("plugin %q is not installed; call plugin_manage(action='install', plugin_id=%q) first", id, id))
	}
	if saveErr != nil {
		m.recordAudit(act, id, "error")
		return pluginManageError(act, protocol.ErrorCode(toolspec.ErrCodeInvalidParams), saveErr.Error())
	}

	started := false
	var startErrMsg string
	var exposedTools []string
	if m.PluginHost != nil {
		m.PluginHost.SetDataDir(updatedCfg.DataDir)
		if enable {
			m.PluginHost.Stop(id)
			descs, sErr := m.PluginHost.Start(ctx, id, pcfg)
			if sErr != nil {
				startErrMsg = sErr.Error()
			} else {
				started = true
				for _, d := range descs {
					exposedTools = append(exposedTools, d.Name)
				}
				slices.Sort(exposedTools)
			}
		} else {
			m.PluginHost.Stop(id)
		}
	}
	if m.OnPluginsChanged != nil {
		m.OnPluginsChanged(updatedCfg)
	}
	m.recordAudit(act, id, "ok")

	resp := map[string]any{
		"ok":        true,
		"action":    act,
		"plugin_id": id,
		"enabled":   enable,
		"running":   started,
		"tools":     exposedTools,
	}
	if startErrMsg != "" {
		resp["start_error"] = startErrMsg
	}
	return pluginManageJSON(resp, act, false, "")
}

func (m *PluginLifecycleManager) handleUninstall(args map[string]any) protocol.CallResult {
	id := strings.ToLower(strings.TrimSpace(pmStringArg(args, "plugin_id")))
	if err := ValidatePluginID(id); err != nil {
		return pluginManageError("uninstall", protocol.ErrorCode(toolspec.ErrCodeInvalidParams), err.Error())
	}
	var updatedCfg Config
	var notFound bool
	var saveErr error
	m.withLock(func() {
		cfg, lErr := LoadConfig(m.configPath())
		if lErr != nil {
			saveErr = lErr
			return
		}
		if _, ok := cfg.Plugins[id]; !ok {
			notFound = true
			return
		}
		delete(cfg.Plugins, id)
		if wErr := SaveConfig(m.configPath(), cfg); wErr != nil {
			saveErr = wErr
			return
		}
		updatedCfg = cfg
	})
	if notFound {
		return pluginManageError("uninstall", protocol.ErrorCode(toolspec.ErrCodeNotFound), fmt.Sprintf("plugin %q is not installed", id))
	}
	if saveErr != nil {
		m.recordAudit("uninstall", id, "error")
		return pluginManageError("uninstall", protocol.ErrorCode(toolspec.ErrCodeInternal), fmt.Sprintf("save agent config: %v", saveErr))
	}
	if m.PluginHost != nil {
		m.PluginHost.Stop(id)
	}
	if m.OnPluginsChanged != nil {
		m.OnPluginsChanged(updatedCfg)
	}
	m.recordAudit("uninstall", id, "ok")
	return pluginManageJSON(map[string]any{
		"ok":        true,
		"action":    "uninstall",
		"plugin_id": id,
		"installed": false,
		"running":   false,
	}, "uninstall", false, "")
}

// ReconcilePlugins hot-reconciles PluginHost sessions against next.Plugins:
// stops removed/disabled plugins and starts newly enabled ones.
func (m *PluginLifecycleManager) ReconcilePlugins(ctx context.Context, next Config) {
	if m == nil || m.PluginHost == nil {
		return
	}
	running := m.runningSet()
	for id := range running {
		pcfg, ok := next.Plugins[id]
		if !ok || !pcfg.Enabled {
			m.PluginHost.Stop(id)
		}
	}
	for id, pcfg := range next.Plugins {
		if !pcfg.Enabled {
			continue
		}
		if running[strings.ToLower(id)] {
			continue
		}
		startCtx, startCancel := context.WithTimeout(ctx, 15*time.Second)
		_, err := m.PluginHost.Start(startCtx, id, pcfg)
		startCancel()
		if err != nil && m.Logger != nil {
			m.Logger.Warn("failed to hot-start plugin during reconcile", "plugin", id, "error", err)
		}
	}
}

func pmStringArg(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func pmBoolArg(args map[string]any, key string, def bool) bool {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	b, ok := v.(bool)
	if !ok {
		return def
	}
	return b
}

func pmStringSetArg(args map[string]any, key string) map[string]struct{} {
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil
	}
	out := make(map[string]struct{})
	switch v := raw.(type) {
	case []string:
		for _, item := range v {
			if s := strings.ToLower(strings.TrimSpace(item)); s != "" {
				out[s] = struct{}{}
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if clean := strings.ToLower(strings.TrimSpace(s)); clean != "" {
					out[clean] = struct{}{}
				}
			}
		}
	}
	return out
}
