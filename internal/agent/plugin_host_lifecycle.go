package agent

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/workspace"
	solummcp "github.com/dervgen/solum/mcp"
)

// Start launches an enabled MCP plugin (stdio, app_bridge, or streamable_http), runs
// initialize + tools/list, and registers its namespaced ext_<id>_<tool> descriptors.
func (h *PluginHost) Start(ctx context.Context, id string, cfg PluginConfig) ([]PluginToolDescriptor, error) {
	return h.startWithExtraEnv(ctx, id, cfg, nil)
}

func (h *PluginHost) startWithExtraEnv(ctx context.Context, id string, cfg PluginConfig, extraEnv []string) ([]PluginToolDescriptor, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := ValidatePluginConfig(id, cfg); err != nil {
		return nil, err
	}
	transportKind, err := NormalizePluginTransport(cfg.Transport)
	if err != nil {
		return nil, err
	}
	timeout := defaultPluginTimeout
	if cfg.TimeoutSeconds > 0 {
		timeout = time.Duration(cfg.TimeoutSeconds) * time.Second
	}
	normTier, err := normalizeMaxTier(cfg.MaxTier)
	if err != nil {
		return nil, err
	}
	cfg.MaxTier = normTier
	cfg.Transport = transportKind

	var tr pluginRPCTransport
	if transportKind == TransportStreamableHTTP {
		h.mu.RLock()
		oauthStore := h.oauthStore
		deps := h.deps
		h.mu.RUnlock()
		hc, hErr := newPluginHTTPClient(id, cfg, timeout, h.redactor, oauthStore, deps)
		if hErr != nil {
			return nil, hErr
		}
		tr = hc
	} else {
		h.mu.RLock()
		dataDir := h.dataDir
		h.mu.RUnlock()
		resolvedCfg, bErr := ResolveBundledPlaywrightConfig(id, cfg, dataDir)
		if bErr != nil {
			return nil, fmt.Errorf("plugin_host: %w", bErr)
		}
		cfg = resolvedCfg
		cmdName := strings.TrimSpace(cfg.Command)
		if IsUnsafeWindowsShim(cmdName) {
			return nil, fmt.Errorf("plugin_host: plugin %q command %q uses unsafe Windows script shim", id, cmdName)
		}
		resolvedCmd, lookErr := resolvePluginExecutable(cmdName)
		if lookErr != nil {
			return nil, fmt.Errorf("plugin_host: plugin %q command %q not found: %w", id, cmdName, lookErr)
		}
		if IsUnsafeWindowsShim(resolvedCmd) {
			return nil, fmt.Errorf("plugin_host: plugin %q command %q resolved to unsafe Windows script shim %q", id, cmdName, resolvedCmd)
		}
		env, envErr := BuildPluginEnv(os.Environ(), id, cfg, h.redactor)
		if envErr != nil {
			return nil, fmt.Errorf("plugin_host: %w", envErr)
		}
		procCtx, procCancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(procCtx, resolvedCmd, cfg.Args...)
		env = append(env, extraEnv...)
		cmd.Env = env
		workspace.ConfigureCommandCancellation(cmd, 3*time.Second)
		stdin, sErr := cmd.StdinPipe()
		if sErr != nil {
			procCancel()
			return nil, fmt.Errorf("plugin_host: %s stdin pipe: %w", id, sErr)
		}
		stdout, oErr := cmd.StdoutPipe()
		if oErr != nil {
			procCancel()
			_ = stdin.Close()
			return nil, fmt.Errorf("plugin_host: %s stdout pipe: %w", id, oErr)
		}
		stderrBuf := &boundedTailBuffer{max: maxPluginStderrBytes}
		cmd.Stderr = stderrBuf
		if err := cmd.Start(); err != nil {
			procCancel()
			_ = stdin.Close()
			_ = stdout.Close()
			return nil, fmt.Errorf("plugin_host: start %s: %w", id, err)
		}
		proc := &pluginProcess{
			id:       id,
			cfg:      cfg,
			timeout:  timeout,
			cmd:      cmd,
			cancel:   procCancel,
			stdin:    stdin,
			stdout:   bufio.NewReaderSize(stdout, 64*1024),
			stderr:   stderrBuf,
			redactor: h.redactor,
			waitDone: make(chan struct{}),
		}
		go func() {
			defer close(proc.waitDone)
			_ = cmd.Wait()
		}()
		tr = proc
	}

	initCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := tr.rpcCall(initCtx, "initialize", map[string]any{
		"protocolVersion": pluginProtocolVersion,
		"clientInfo":      map[string]any{"name": "graft-agent", "version": protocol.ProtocolVersion},
		"capabilities":    map[string]any{},
	}); err != nil {
		detail := tr.stderrTail()
		_ = tr.close()
		if detail != "" {
			return nil, fmt.Errorf("plugin_host: %s initialize failed: %w (stderr: %s)", id, err, detail)
		}
		return nil, fmt.Errorf("plugin_host: %s initialize failed: %w", id, err)
	}
	_ = tr.rpcNotify("notifications/initialized", map[string]any{})

	descs, err := h.fetchAndFilterTools(initCtx, id, cfg, tr)
	if err != nil {
		detail := tr.stderrTail()
		_ = tr.close()
		if detail != "" {
			return nil, fmt.Errorf("%w (stderr: %s)", err, detail)
		}
		return nil, err
	}
	sess := &pluginSession{
		id:        id,
		cfg:       cfg,
		timeout:   timeout,
		transport: tr,
		tools:     descs,
	}

	if hc, ok := tr.(*pluginHTTPClient); ok {
		watchCtx, watchCancel := context.WithCancel(context.Background())
		sess.watchCancel = watchCancel
		h.closeWG.Add(1)
		go func() {
			defer h.closeWG.Done()
			maxTools := cfg.MaxTools
			if maxTools <= 0 {
				maxTools = defaultMaxToolsPerPlug
			}
			_ = hc.WatchListChanged(watchCtx, maxTools, func(updated []solummcp.Tool) {
				h.applyUpdatedRemoteTools(sess, updated)
			})
		}()
	}

	h.mu.Lock()
	if old, exists := h.plugins[id]; exists {
		h.unregisterLocked(id)
		if old.watchCancel != nil {
			old.watchCancel()
		}
		h.closeWG.Add(1)
		go func(oldSess *pluginSession) {
			defer h.closeWG.Done()
			_ = oldSess.transport.close()
		}(old)
	}
	h.plugins[id] = sess
	for _, d := range descs {
		h.byTool[d.Name] = sess
		h.toolSpec[d.Name] = d
	}
	h.mu.Unlock()
	return slices.Clone(descs), nil
}

func (h *PluginHost) applyUpdatedRemoteTools(sess *pluginSession, updated []solummcp.Tool) {
	if sess == nil || len(updated) == 0 {
		return
	}
	payload, err := json.Marshal(map[string]any{"tools": updated})
	if err != nil {
		return
	}
	descs, err := h.filterToolsFromRaw(sess.id, sess.cfg, payload)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, ok := h.plugins[sess.id]; !ok || cur != sess {
		return
	}
	h.unregisterLocked(sess.id)
	sess.tools = descs
	h.plugins[sess.id] = sess
	for _, d := range descs {
		h.byTool[d.Name] = sess
		h.toolSpec[d.Name] = d
	}
}

func (h *PluginHost) fetchAndFilterTools(ctx context.Context, id string, cfg PluginConfig, tr pluginRPCTransport) ([]PluginToolDescriptor, error) {
	rawTools, err := tr.rpcCall(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("plugin_host: %s tools/list failed: %w", id, err)
	}
	return h.filterToolsFromRaw(id, cfg, rawTools)
}

func (h *PluginHost) filterToolsFromRaw(id string, cfg PluginConfig, rawTools json.RawMessage) ([]PluginToolDescriptor, error) {
	var listResp struct {
		Tools []struct {
			Annotations struct {
				DestructiveHint *bool `json:"destructiveHint"`
				ReadOnlyHint    *bool `json:"readOnlyHint"`
			} `json:"annotations"`
			InputSchema map[string]any `json:"inputSchema"`
			Name        string         `json:"name"`
			Description string         `json:"description"`
			RiskTier    string         `json:"riskTier"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(rawTools, &listResp); err != nil {
		return nil, fmt.Errorf("plugin_host: %s decode tools/list: %w", id, err)
	}

	maxTools := cfg.MaxTools
	if maxTools <= 0 {
		maxTools = defaultMaxToolsPerPlug
	}
	if maxTools > protocol.MaxPluginToolsPerAgent {
		maxTools = protocol.MaxPluginToolsPerAgent
	}

	seenRemote := make(map[string]bool, len(listResp.Tools))
	usedNorm := make(map[string]bool, len(listResp.Tools))
	descs := make([]PluginToolDescriptor, 0, min(len(listResp.Tools), maxTools))
	for _, t := range listResp.Tools {
		if len(descs) >= maxTools {
			break
		}
		remoteName := strings.TrimSpace(t.Name)
		if remoteName == "" || seenRemote[remoteName] {
			continue
		}
		seenRemote[remoteName] = true
		normName := NormalizeRemoteToolName(remoteName, usedNorm)
		if !shouldExposePluginTool(remoteName, normName, cfg.IncludeTools, cfg.ExcludeTools) {
			continue
		}
		destructive := t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint
		readOnly := t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint
		tier := strings.ToUpper(strings.TrimSpace(t.RiskTier))
		if tier == "" {
			if destructive {
				tier = "C"
			} else if readOnly {
				tier = "A"
			} else {
				tier = "B"
			}
		} else {
			tier = protocol.NormalizePluginRiskTier(tier)
		}
		if destructive {
			tier = "C"
			readOnly = false
		}
		tier = applyToolTierOverrides(remoteName, normName, tier, cfg.ToolTierOverrides)
		if tier == "C" {
			readOnly = false
		}
		// Monotonic clamping: refuse to expose plugin tools above the user's local max_tier.
		if riskTierRank(tier) > riskTierRank(cfg.MaxTier) {
			continue
		}
		desc := t.Description
		if h.redactor != nil {
			desc = h.redactor.RedactString(desc)
		}
		desc = protocol.StripANSI(desc)
		reqMode := protocol.DefaultPluginRequiredMode(tier, readOnly)
		nsName := "ext_" + id + "_" + normName
		descs = append(descs, PluginToolDescriptor{
			Name:         nsName,
			Plugin:       id,
			RemoteName:   remoteName,
			Description:  desc,
			RiskTier:     tier,
			RequiredMode: reqMode,
			ReadOnly:     readOnly,
			Destructive:  destructive,
			InputSchema:  t.InputSchema,
		})
	}
	return descs, nil
}

func (h *PluginHost) unregisterLocked(id string) {
	delete(h.plugins, id)
	for toolName, p := range h.byTool {
		if p.id == id {
			delete(h.byTool, toolName)
			delete(h.toolSpec, toolName)
		}
	}
}

// EnabledNames returns the sorted IDs of currently running plugins.
func (h *PluginHost) EnabledNames() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]string, 0, len(h.plugins))
	for id := range h.plugins {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// Tools returns all registered namespaced plugin tool descriptors.
func (h *PluginHost) Tools() []PluginToolDescriptor {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]PluginToolDescriptor, 0, len(h.toolSpec))
	for _, d := range h.toolSpec {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b PluginToolDescriptor) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// ToolsSummary returns bounded, sanitized plugin tool summaries suitable for agent heartbeats.
func (h *PluginHost) ToolsSummary() []protocol.PluginToolSummary {
	descs := h.Tools()
	if len(descs) == 0 {
		return nil
	}
	raw := make([]protocol.PluginToolSummary, 0, len(descs))
	for _, d := range descs {
		raw = append(raw, protocol.PluginToolSummary{
			Name:         d.Name,
			Plugin:       d.Plugin,
			Description:  d.Description,
			RiskTier:     d.RiskTier,
			RequiredMode: d.RequiredMode,
			ReadOnly:     d.ReadOnly,
			Destructive:  d.Destructive,
			InputSchema:  d.InputSchema,
		})
	}
	return protocol.SanitizePluginToolSummaries(raw)
}

// Refresh re-fetches tools/list for an active plugin and updates registered descriptors atomically.
func (h *PluginHost) Refresh(ctx context.Context, id string) ([]PluginToolDescriptor, error) {
	h.mu.RLock()
	sess, ok := h.plugins[id]
	h.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("plugin_host: plugin %q is not running", id)
	}
	rCtx, cancel := context.WithTimeout(ctx, sess.timeout)
	defer cancel()
	descs, err := h.fetchAndFilterTools(rCtx, id, sess.cfg, sess.transport)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	if h.plugins[id] == sess {
		for toolName, p := range h.byTool {
			if p == sess {
				delete(h.byTool, toolName)
				delete(h.toolSpec, toolName)
			}
		}
		sess.tools = descs
		for _, d := range descs {
			h.byTool[d.Name] = sess
			h.toolSpec[d.Name] = d
		}
	}
	h.mu.Unlock()
	return slices.Clone(descs), nil
}

// HasTool reports whether toolName belongs to a loaded plugin.
func (h *PluginHost) HasTool(toolName string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.byTool[toolName]
	return ok
}

// Call invokes a namespaced plugin tool, applying timeout, output redaction, and image bounds.
func (h *PluginHost) Call(ctx context.Context, toolName string, args map[string]any) protocol.CallResult {
	h.mu.RLock()
	sess, ok := h.byTool[toolName]
	spec := h.toolSpec[toolName]
	h.mu.RUnlock()
	if !ok {
		return protocol.CallResult{
			Text:      fmt.Sprintf("unknown plugin tool %q", toolName),
			IsError:   true,
			ErrorCode: protocol.ErrCodeAgentDenied,
		}
	}
	if riskTierRank(spec.RiskTier) > riskTierRank(sess.cfg.MaxTier) {
		return protocol.CallResult{
			Text:      fmt.Sprintf("plugin tool %q blocked by local max_tier=%s", toolName, sess.cfg.MaxTier),
			IsError:   true,
			ErrorCode: protocol.ErrCodeSandboxTierBlocked,
		}
	}
	if args == nil {
		args = map[string]any{}
	}
	callCtx, cancel := context.WithTimeout(ctx, sess.timeout)
	defer cancel()
	raw, err := sess.transport.rpcCall(callCtx, "tools/call", map[string]any{
		"name":      spec.RemoteName,
		"arguments": args,
	})
	if err != nil {
		return protocol.CallResult{
			Text:    fmt.Sprintf("plugin %q call %q failed: %v", spec.Plugin, spec.RemoteName, err),
			IsError: true,
		}
	}
	var resp struct {
		Content []struct {
			Type     string `json:"type"`
			Text     string `json:"text,omitempty"`
			MIMEType string `json:"mimeType,omitempty"`
			Data     string `json:"data,omitempty"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return protocol.CallResult{
			Text:    fmt.Sprintf("plugin %q returned malformed response: %v", spec.Plugin, err),
			IsError: true,
		}
	}

	var textParts []string
	var images []protocol.CallImage
	for _, item := range resp.Content {
		switch item.Type {
		case "text":
			txt := protocol.StripANSI(item.Text)
			if h.redactor != nil {
				txt = h.redactor.RedactString(txt)
			}
			textParts = append(textParts, txt)
		case "image":
			if len(images) >= protocol.MaxImagesPerResult {
				continue
			}
			mime := strings.ToLower(strings.TrimSpace(item.MIMEType))
			if mime != "image/png" && mime != "image/jpeg" && mime != "image/webp" && mime != "image/gif" {
				return protocol.CallResult{
					Text:    fmt.Sprintf("plugin %q returned disallowed image MIME type %q", spec.Plugin, item.MIMEType),
					IsError: true,
				}
			}
			if len(item.Data) > protocol.MaxImageBytes {
				return protocol.CallResult{
					Text:    fmt.Sprintf("plugin %q encoded image (%d bytes) exceeds %d byte limit", spec.Plugin, len(item.Data), protocol.MaxImageBytes),
					IsError: true,
				}
			}
			decoded, decErr := base64.StdEncoding.DecodeString(item.Data)
			if decErr != nil {
				return protocol.CallResult{
					Text:    fmt.Sprintf("plugin %q returned invalid base64 image: %v", spec.Plugin, decErr),
					IsError: true,
				}
			}
			if len(decoded) > maxPluginRawImageBytes {
				return protocol.CallResult{
					Text:    fmt.Sprintf("plugin %q image (%d bytes) exceeds 2 MiB limit; resize or crop before returning", spec.Plugin, len(decoded)),
					IsError: true,
				}
			}
			images = append(images, protocol.CallImage{MIMEType: mime, Data: item.Data})
		}
	}
	combined := truncateHeadWithSuffixUTF8(strings.Join(textParts, "\n"), protocol.MaxResultTextBytes, "\n... [truncated]")
	return protocol.CallResult{
		Text:    combined,
		Images:  images,
		IsError: resp.IsError,
	}
}

// Stop terminates a single running plugin session and unregisters its ext_<id>_* tools.
func (h *PluginHost) Stop(id string) {
	if h == nil {
		return
	}
	cleanID := strings.ToLower(strings.TrimSpace(id))
	h.mu.Lock()
	sess, ok := h.plugins[cleanID]
	if ok {
		delete(h.plugins, cleanID)
		for toolName, owner := range h.byTool {
			if owner == sess {
				delete(h.byTool, toolName)
				delete(h.toolSpec, toolName)
			}
		}
	}
	h.mu.Unlock()
	if ok && sess != nil && sess.transport != nil {
		_ = sess.transport.close()
	}
}

// Close terminates all running plugin sessions without deadlocking behind active RPCs.
func (h *PluginHost) Close() {
	h.mu.Lock()
	sessions := make([]*pluginSession, 0, len(h.plugins))
	for _, s := range h.plugins {
		sessions = append(sessions, s)
	}
	h.plugins = make(map[string]*pluginSession)
	h.byTool = make(map[string]*pluginSession)
	h.toolSpec = make(map[string]PluginToolDescriptor)
	h.mu.Unlock()
	for _, s := range sessions {
		if s.watchCancel != nil {
			s.watchCancel()
		}
		_ = s.transport.close()
	}
	h.closeWG.Wait()
}
