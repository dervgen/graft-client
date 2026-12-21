package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-client/internal/telemetry"
	"github.com/dervgen/graft-client/internal/workspace"
	"github.com/dervgen/graft-client/protocol"
)

const (
	defaultPluginTimeout   = 60 * time.Second
	maxPluginLineBytes     = 4 * 1024 * 1024 // 4 MiB JSON-RPC line ceiling
	maxPluginRawImageBytes = 2 * 1024 * 1024 // 2 MiB raw image limit matching read_file(mode="image")
	maxPluginStderrBytes   = 8 * 1024
	maxPluginRPCFrames     = 128 // skip at most 128 interleaved notifications per RPC call
)

var (
	validPluginIDRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,23}$`)
	validPluginRemoteToolRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
)

// PluginConfig declares an optional local MCP stdio plugin managed by graft-agent.
// Plugins are opt-in (default disabled) and run with scrubbed environments.
type PluginConfig struct {
	Enabled        bool           `json:"enabled"`
	Command        string         `json:"command"`
	Args           []string       `json:"args,omitempty"`
	MaxTier        string         `json:"max_tier,omitempty"` // "A" | "B" | "C" (default "B")
	TimeoutSeconds int            `json:"timeout_seconds,omitempty"`
	Config         map[string]any `json:"config,omitempty"`
}

// PluginToolDescriptor is the namespaced metadata surfaced to graft-connector.
type PluginToolDescriptor struct {
	Name        string         `json:"name"` // ext_<plugin>_<tool>
	Plugin      string         `json:"plugin"`
	RemoteName  string         `json:"remote_name"`
	Description string         `json:"description,omitempty"`
	RiskTier    string         `json:"risk_tier"` // "A" | "B" | "C"
	InputSchema map[string]any `json:"inputSchema,omitempty"`
}

type boundedTailBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		return len(p), nil
	}
	if len(p) >= b.max {
		b.buf.Reset()
		_, _ = b.buf.Write(p[len(p)-b.max:])
		return len(p), nil
	}
	if b.buf.Len()+len(p) > b.max {
		drop := b.buf.Len() + len(p) - b.max
		rem := append([]byte(nil), b.buf.Bytes()[drop:]...)
		b.buf.Reset()
		_, _ = b.buf.Write(rem)
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *boundedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

type pluginProcess struct {
	id       string
	cfg      PluginConfig
	timeout  time.Duration
	cmd      *exec.Cmd
	cancel   context.CancelFunc
	stdin    io.WriteCloser
	stdout   *bufio.Reader
	stderr   *boundedTailBuffer
	redactor *telemetry.Redactor
	rpcMu    sync.Mutex
	closed   atomic.Bool
	waitDone chan struct{}
	nextID   atomic.Int64
	tools    []PluginToolDescriptor
}

// PluginHost supervises local MCP stdio plugin subprocesses under strict naming,
// environment scrubbing, risk-tier ceilings, output redaction, and image bounds.
type PluginHost struct {
	redactor *telemetry.Redactor
	mu       sync.RWMutex
	plugins  map[string]*pluginProcess
	byTool   map[string]*pluginProcess
	toolSpec map[string]PluginToolDescriptor
	closeWG  sync.WaitGroup
}

// NewPluginHost creates an empty PluginHost.
func NewPluginHost(redactor *telemetry.Redactor) *PluginHost {
	return &PluginHost{
		redactor: redactor,
		plugins:  make(map[string]*pluginProcess),
		byTool:   make(map[string]*pluginProcess),
		toolSpec: make(map[string]PluginToolDescriptor),
	}
}

// ValidatePluginID validates safe plugin namespace identifiers.
func ValidatePluginID(id string) error {
	if !validPluginIDRe.MatchString(id) {
		return fmt.Errorf("plugin_host: invalid plugin id %q (expected ^[a-z0-9][a-z0-9_-]{1,23}$)", id)
	}
	return nil
}

func riskTierRank(tier string) int {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "A":
		return 1
	case "B":
		return 2
	case "C":
		return 3
	default:
		return 3 // fail-closed: unknown tier treated as highest risk
	}
}

func normalizeMaxTier(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "":
		return "B", nil
	case "A":
		return "A", nil
	case "B":
		return "B", nil
	case "C":
		return "C", nil
	default:
		return "", fmt.Errorf("plugin_host: invalid max_tier %q (expected A, B, or C)", raw)
	}
}

var allowedPluginEnvKeys = []string{
	"PATH", "PATHEXT", "HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR",
	"SYSTEMROOT", "WINDIR", "COMSPEC", "LOCALAPPDATA", "APPDATA",
	"XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY",
}

// ScrubbedPluginEnv constructs a minimal child environment block that strips
// cloud credentials, Git tokens, LLM API keys, and graft-agent device tokens.
func ScrubbedPluginEnv(base []string, pluginID string, cfg map[string]any) []string {
	out := make([]string, 0, len(allowedPluginEnvKeys)+3)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if slices.Contains(allowedPluginEnvKeys, strings.ToUpper(strings.TrimSpace(k))) {
			out = append(out, kv)
		}
	}
	out = append(out, "GRAFT_PLUGIN_ID="+pluginID)
	if len(cfg) > 0 {
		if raw, err := json.Marshal(cfg); err == nil {
			out = append(out, "GRAFT_PLUGIN_CONFIG="+string(raw))
		}
	}
	return out
}

// Start launches an enabled MCP stdio plugin, runs initialize + tools/list, and registers
// its namespaced ext_<id>_<tool> descriptors.
func (h *PluginHost) Start(ctx context.Context, id string, cfg PluginConfig) ([]PluginToolDescriptor, error) {
	return h.startWithExtraEnv(ctx, id, cfg, nil)
}

func (h *PluginHost) startWithExtraEnv(ctx context.Context, id string, cfg PluginConfig, extraEnv []string) ([]PluginToolDescriptor, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := ValidatePluginID(id); err != nil {
		return nil, err
	}
	cmdName := strings.TrimSpace(cfg.Command)
	if cmdName == "" || strings.ContainsRune(cmdName, '\x00') {
		return nil, fmt.Errorf("plugin_host: plugin %q command must not be empty", id)
	}
	for i, arg := range cfg.Args {
		if strings.ContainsRune(arg, '\x00') {
			return nil, fmt.Errorf("plugin_host: plugin %q args[%d] contains NUL byte", id, i)
		}
	}
	if IsUnsafeWindowsShim(cmdName) {
		return nil, fmt.Errorf("plugin_host: plugin %q command %q uses unsafe Windows script shim", id, cmdName)
	}
	resolvedCmd, err := exec.LookPath(cmdName)
	if err != nil {
		return nil, fmt.Errorf("plugin_host: plugin %q command %q not found: %w", id, cmdName, err)
	}
	if IsUnsafeWindowsShim(resolvedCmd) {
		return nil, fmt.Errorf("plugin_host: plugin %q command %q resolved to unsafe Windows script shim %q", id, cmdName, resolvedCmd)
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

	procCtx, procCancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(procCtx, resolvedCmd, cfg.Args...)
	cmd.Env = append(ScrubbedPluginEnv(os.Environ(), id, cfg.Config), extraEnv...)
	workspace.ConfigureCommandCancellation(cmd, 3*time.Second)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		procCancel()
		return nil, fmt.Errorf("plugin_host: %s stdin pipe: %w", id, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		procCancel()
		_ = stdin.Close()
		return nil, fmt.Errorf("plugin_host: %s stdout pipe: %w", id, err)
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

	initCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := proc.rpcCall(initCtx, "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"clientInfo":      map[string]any{"name": "graft-agent", "version": protocol.ProtocolVersion},
		"capabilities":    map[string]any{},
	}); err != nil {
		detail := proc.stderrTail()
		_ = proc.close()
		if detail != "" {
			return nil, fmt.Errorf("plugin_host: %s initialize failed: %w (stderr: %s)", id, err, detail)
		}
		return nil, fmt.Errorf("plugin_host: %s initialize failed: %w", id, err)
	}
	_ = proc.rpcNotify("notifications/initialized", map[string]any{})

	rawTools, err := proc.rpcCall(initCtx, "tools/list", map[string]any{})
	if err != nil {
		detail := proc.stderrTail()
		_ = proc.close()
		if detail != "" {
			return nil, fmt.Errorf("plugin_host: %s tools/list failed: %w (stderr: %s)", id, err, detail)
		}
		return nil, fmt.Errorf("plugin_host: %s tools/list failed: %w", id, err)
	}
	var listResp struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
			RiskTier    string         `json:"riskTier"`
			Annotations struct {
				DestructiveHint *bool `json:"destructiveHint"`
				ReadOnlyHint    *bool `json:"readOnlyHint"`
			} `json:"annotations"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(rawTools, &listResp); err != nil {
		_ = proc.close()
		return nil, fmt.Errorf("plugin_host: %s decode tools/list: %w", id, err)
	}

	seenRemote := make(map[string]bool, len(listResp.Tools))
	descs := make([]PluginToolDescriptor, 0, len(listResp.Tools))
	for _, t := range listResp.Tools {
		remoteName := strings.TrimSpace(t.Name)
		if !validPluginRemoteToolRe.MatchString(remoteName) || seenRemote[remoteName] {
			continue
		}
		seenRemote[remoteName] = true
		tier := strings.ToUpper(strings.TrimSpace(t.RiskTier))
		if tier == "" {
			if t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint {
				tier = "C"
			} else if t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint {
				tier = "A"
			} else {
				tier = "B"
			}
		}
		// Monotonic clamping: refuse to expose plugin tools above the user's local max_tier.
		if riskTierRank(tier) > riskTierRank(cfg.MaxTier) {
			continue
		}
		nsName := "ext_" + id + "_" + remoteName
		descs = append(descs, PluginToolDescriptor{
			Name:        nsName,
			Plugin:      id,
			RemoteName:  remoteName,
			Description: t.Description,
			RiskTier:    tier,
			InputSchema: t.InputSchema,
		})
	}
	proc.tools = descs

	h.mu.Lock()
	if old, exists := h.plugins[id]; exists {
		h.unregisterLocked(id)
		h.closeWG.Add(1)
		go func(oldProc *pluginProcess) {
			defer h.closeWG.Done()
			_ = oldProc.close()
		}(old)
	}
	h.plugins[id] = proc
	for _, d := range descs {
		h.byTool[d.Name] = proc
		h.toolSpec[d.Name] = d
	}
	h.mu.Unlock()
	return slices.Clone(descs), nil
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
	proc, ok := h.byTool[toolName]
	spec := h.toolSpec[toolName]
	h.mu.RUnlock()
	if !ok {
		return protocol.CallResult{
			Text:      fmt.Sprintf("unknown plugin tool %q", toolName),
			IsError:   true,
			ErrorCode: protocol.ErrCodeAgentDenied,
		}
	}
	if riskTierRank(spec.RiskTier) > riskTierRank(proc.cfg.MaxTier) {
		return protocol.CallResult{
			Text:      fmt.Sprintf("plugin tool %q blocked by local max_tier=%s", toolName, proc.cfg.MaxTier),
			IsError:   true,
			ErrorCode: protocol.ErrCodeSandboxTierBlocked,
		}
	}
	if args == nil {
		args = map[string]any{}
	}
	callCtx, cancel := context.WithTimeout(ctx, proc.timeout)
	defer cancel()
	raw, err := proc.rpcCall(callCtx, "tools/call", map[string]any{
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
		IsError bool `json:"isError"`
		Content []struct {
			Type     string `json:"type"`
			Text     string `json:"text,omitempty"`
			MIMEType string `json:"mimeType,omitempty"`
			Data     string `json:"data,omitempty"`
		} `json:"content"`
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

// Close terminates all running plugin subprocesses without deadlocking behind active RPCs.
func (h *PluginHost) Close() {
	h.mu.Lock()
	procs := make([]*pluginProcess, 0, len(h.plugins))
	for _, p := range h.plugins {
		procs = append(procs, p)
	}
	h.plugins = make(map[string]*pluginProcess)
	h.byTool = make(map[string]*pluginProcess)
	h.toolSpec = make(map[string]PluginToolDescriptor)
	h.mu.Unlock()
	for _, p := range procs {
		_ = p.close()
	}
	h.closeWG.Wait()
}

func (p *pluginProcess) stderrTail() string {
	if p.stderr == nil {
		return ""
	}
	txt := p.stderr.String()
	if p.redactor != nil {
		txt = p.redactor.RedactString(txt)
	}
	return txt
}

func (p *pluginProcess) rpcNotify(method string, params any) error {
	if p.closed.Load() {
		return errors.New("plugin_host: plugin closed")
	}
	p.rpcMu.Lock()
	defer p.rpcMu.Unlock()
	if p.closed.Load() {
		return errors.New("plugin_host: plugin closed")
	}
	msg, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return err
	}
	_, err = p.stdin.Write(append(msg, '\n'))
	return err
}

func (p *pluginProcess) rpcCall(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if p.closed.Load() {
		return nil, errors.New("plugin_host: plugin closed")
	}
	id := p.nextID.Add(1)
	reqBytes, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}

	p.rpcMu.Lock()
	defer p.rpcMu.Unlock()
	if p.closed.Load() {
		return nil, errors.New("plugin_host: plugin closed")
	}
	if _, err := p.stdin.Write(append(reqBytes, '\n')); err != nil {
		return nil, err
	}

	type readResult struct {
		result json.RawMessage
		err    error
	}
	resCh := make(chan readResult, 1)
	go func() {
		for frames := 0; frames < maxPluginRPCFrames; frames++ {
			line, rErr := readLineBounded(p.stdout, maxPluginLineBytes)
			if rErr != nil {
				resCh <- readResult{err: rErr}
				return
			}
			var env struct {
				ID     *int64          `json:"id"`
				Method string          `json:"method"`
				Result json.RawMessage `json:"result"`
				Error  *struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(line, &env); err != nil {
				resCh <- readResult{err: err}
				return
			}
			// Skip interleaved server-to-client notifications (no id).
			if env.ID == nil {
				continue
			}
			if *env.ID != id {
				continue
			}
			if env.Error != nil {
				resCh <- readResult{err: fmt.Errorf("rpc error %d: %s", env.Error.Code, env.Error.Message)}
				return
			}
			resCh <- readResult{result: env.Result}
			return
		}
		resCh <- readResult{err: errors.New("plugin_host: exceeded max interleaved RPC notifications")}
	}()

	select {
	case <-ctx.Done():
		_ = p.close()
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-resCh:
			timer.Stop()
		case <-timer.C:
		}
		return nil, ctx.Err()
	case rr := <-resCh:
		return rr.result, rr.err
	}
}

func readLineBounded(r *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		if len(out)+len(frag) > limit {
			return nil, errors.New("plugin_host: response line exceeds 4 MiB limit")
		}
		out = append(out, frag...)
		if !isPrefix {
			return out, nil
		}
	}
}

// close terminates the subprocess without acquiring rpcMu so active RPC waiters unblock immediately.
func (p *pluginProcess) close() error {
	if !p.closed.CompareAndSwap(false, true) {
		<-p.waitDone
		return nil
	}
	_ = p.stdin.Close()
	if p.cancel != nil {
		p.cancel()
	}
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	select {
	case <-p.waitDone:
	case <-time.After(3 * time.Second):
	}
	return nil
}
