package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-client/protocol"
)

// LocalExecutor runs an inbound MCP tool call locally on the agent machine.
// emitChunk is safe to call repeatedly with redacted stdout/stderr preview chunks.
type LocalExecutor interface {
	Execute(ctx context.Context, req protocol.CallRequest, emitChunk func(stream, data string)) protocol.CallResult
	SandboxTier() protocol.SandboxTier
	Workspaces() []protocol.WorkspaceBrief
	RunningTaskIDs() []string
}

// Runner maintains an outbound SSE tunnel and heartbeat loop against graft-console.
type Runner struct {
	cfg      Config
	token    string
	version  string
	exec     LocalExecutor
	httpCli  *http.Client
	sseCli   *http.Client
	logger   *slog.Logger
	activity *ActivityStore
	plugins  *PluginHost

	mu             sync.Mutex
	inFlight       map[string]context.CancelFunc
	callSem        chan struct{}
	rejectSem      chan struct{}
	callWG         sync.WaitGroup
	lastID         string
	lastPolicy     *protocol.PolicyDocument
	policyRevision int64
	onPolicySync   func(protocol.PolicyDocument)
}

func newAgentHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func truncateTailUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func truncateHeadWithSuffixUTF8(s string, maxBytes int, suffix string) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(suffix) {
		return truncateTailUTF8(suffix, maxBytes)
	}
	cut := maxBytes - len(suffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// SetActivityStore attaches a local ActivityStore so every tool call and cancel
// is recorded (redacted) to disk for CLI and Electron inspection.
func (r *Runner) SetActivityStore(store *ActivityStore) {
	r.mu.Lock()
	r.activity = store
	r.mu.Unlock()
}

// SetPluginHost attaches a PluginHost so heartbeats advertise active plugin IDs.
func (r *Runner) SetPluginHost(host *PluginHost) {
	r.mu.Lock()
	r.plugins = host
	r.mu.Unlock()
}

// SetPolicySyncHandler registers a callback invoked whenever a newer policy_sync event arrives.
func (r *Runner) SetPolicySyncHandler(fn func(protocol.PolicyDocument)) {
	r.mu.Lock()
	r.onPolicySync = fn
	r.mu.Unlock()
}

// PolicyRevision returns the highest policy revision received from graft-console.
func (r *Runner) PolicyRevision() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.policyRevision
}

func clonePolicyDocument(doc protocol.PolicyDocument) protocol.PolicyDocument {
	cp := doc
	if doc.TierOverrides != nil {
		cp.TierOverrides = maps.Clone(doc.TierOverrides)
	}
	if doc.ToolOverrides != nil {
		cp.ToolOverrides = maps.Clone(doc.ToolOverrides)
	}
	if doc.CommandRules != nil {
		cp.CommandRules = make([]protocol.CommandRule, len(doc.CommandRules))
		for i, r := range doc.CommandRules {
			rc := r
			if r.Prefix != nil {
				rc.Prefix = append([]string(nil), r.Prefix...)
			}
			cp.CommandRules[i] = rc
		}
	}
	return cp
}

// LastPolicy returns a deep copy of the latest synced PolicyDocument, if any.
func (r *Runner) LastPolicy() (protocol.PolicyDocument, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastPolicy == nil {
		return protocol.PolicyDocument{}, false
	}
	return clonePolicyDocument(*r.lastPolicy), true
}

func (r *Runner) getActivity() *ActivityStore {
	r.mu.Lock()
	st := r.activity
	r.mu.Unlock()
	return st
}

// NewRunner creates an outbound agent Runner.
func NewRunner(cfg Config, token, version string, exec LocalExecutor, logger *slog.Logger) (*Runner, error) {
	consoleURL, err := protocol.ValidateConsoleURL(cfg.ConsoleURL)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(strings.TrimSpace(token), protocol.AgentTokenPrefix) {
		return nil, errors.New("agent: valid gagt1_* token is required")
	}
	if exec == nil {
		return nil, errors.New("agent: LocalExecutor is required")
	}
	if version == "" {
		version = "1.0.0-dev"
	}
	cfg.ConsoleURL = consoleURL
	slots := cfg.MaxExecConcurrency
	if slots <= 0 {
		slots = 2
	}
	return &Runner{
		cfg:       cfg,
		token:     strings.TrimSpace(token),
		version:   version,
		exec:      exec,
		httpCli:   newAgentHTTPClient(30 * time.Second),
		sseCli:    newAgentHTTPClient(0), // streaming SSE connection
		logger:    logger,
		inFlight:  make(map[string]context.CancelFunc),
		callSem:   make(chan struct{}, max(4, slots*2)),
		rejectSem: make(chan struct{}, 2),
	}, nil
}

// StartDevicePairing initiates RFC 8628-style pairing with graft-console.
func StartDevicePairing(ctx context.Context, consoleURL string, req protocol.DeviceCodeRequest) (protocol.DeviceCodeResponse, error) {
	base, err := protocol.ValidateConsoleURL(consoleURL)
	if err != nil {
		return protocol.DeviceCodeResponse{}, err
	}
	if req.OS == "" {
		req.OS = runtime.GOOS
	}
	if req.Arch == "" {
		req.Arch = runtime.GOARCH
	}
	var resp protocol.DeviceCodeResponse
	if err := doJSON(ctx, newAgentHTTPClient(15*time.Second), http.MethodPost, base+"/api/v1/agent/device/code", "", req, &resp); err != nil {
		return protocol.DeviceCodeResponse{}, err
	}
	return resp, nil
}

// PollDevicePairing polls until the operator approves or denies the pairing code or ctx expires.
func PollDevicePairing(ctx context.Context, consoleURL, deviceCode string, interval time.Duration) (protocol.DeviceTokenResponse, error) {
	base, err := protocol.ValidateConsoleURL(consoleURL)
	if err != nil {
		return protocol.DeviceTokenResponse{}, err
	}
	if interval <= 0 {
		interval = protocol.DevicePollIntervalSeconds * time.Second
	}
	cli := newAgentHTTPClient(15 * time.Second)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		var tok protocol.DeviceTokenResponse
		err := doJSON(ctx, cli, http.MethodPost, base+"/api/v1/agent/device/token", "", protocol.DeviceTokenRequest{DeviceCode: deviceCode}, &tok)
		if err == nil {
			return tok, nil
		}
		if !strings.Contains(err.Error(), "authorization_pending") {
			return protocol.DeviceTokenResponse{}, err
		}
		select {
		case <-ctx.Done():
			return protocol.DeviceTokenResponse{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

// RevokeSelf asks graft-console to revoke the currently authenticated agent token.
func RevokeSelf(ctx context.Context, consoleURL, token string) error {
	base, err := protocol.ValidateConsoleURL(consoleURL)
	if err != nil {
		return err
	}
	return doJSON(ctx, newAgentHTTPClient(15*time.Second), http.MethodPost, base+"/api/v1/agent/logout", token, map[string]any{}, nil)
}

func doJSON(ctx context.Context, cli *http.Client, method, url, bearer string, body any, dst any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Graft-Protocol", protocol.ProtocolVersion)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("agent read %s %s: %w", method, url, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("agent http %s %s: status %d: %s", method, url, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if dst != nil && len(data) > 0 {
		if err := json.Unmarshal(data, dst); err != nil {
			return fmt.Errorf("agent decode %s: %w", url, err)
		}
	}
	return nil
}

// Run blocks until ctx is canceled, maintaining heartbeat and reconnecting SSE with exponential backoff.
func (r *Runner) Run(ctx context.Context) error {
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		r.heartbeatLoop(ctx)
	}()
	defer func() {
		r.cancelAllInFlight()
		<-hbDone
		r.callWG.Wait()
	}()

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := r.runStreamOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if r.logger != nil {
			r.logger.WarnContext(ctx, "agent SSE stream disconnected; reconnecting", "error", err, "backoff", backoff.String())
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

func (r *Runner) heartbeatLoop(ctx context.Context) {
	r.sendHeartbeat(ctx)
	ticker := time.NewTicker(protocol.DefaultHeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.sendHeartbeat(ctx)
		}
	}
}

func (r *Runner) sendHeartbeat(ctx context.Context) {
	r.mu.Lock()
	inFlight := make([]string, 0, len(r.inFlight))
	for cid := range r.inFlight {
		inFlight = append(inFlight, cid)
	}
	r.mu.Unlock()

	projects := make([]protocol.ProjectSummary, 0, len(r.cfg.Projects))
	for _, p := range r.cfg.Projects {
		projects = append(projects, protocol.ProjectSummary{
			Alias:       p.Alias,
			DefaultMode: p.DefaultMode,
			DirectMount: p.CheckoutStrategy == "direct",
		})
	}
	start := time.Now()
	var activePlugins []string
	var pluginTools []protocol.PluginToolSummary
	r.mu.Lock()
	ph := r.plugins
	r.mu.Unlock()
	if ph != nil {
		activePlugins = ph.EnabledNames()
		pluginTools = ph.ToolsSummary()
	}
	effectiveProfiles := r.cfg.CommandProfiles
	if len(effectiveProfiles) == 0 {
		effectiveProfiles = tools.DefaultEnabledProfileIDs()
	}
	hb := protocol.AgentHeartbeatRequest{
		Version:         r.version,
		SandboxTier:     r.exec.SandboxTier(),
		MaxMode:         r.cfg.MaxMode,
		Capabilities:    r.cfg.Capabilities,
		AllowedCommands: r.cfg.AllowedCommands,
		CommandProfiles: effectiveProfiles,
		Plugins:         activePlugins,
		PluginTools:     pluginTools,
		Projects:        projects,
		Workspaces:      r.exec.Workspaces(),
		InFlightCallIDs: inFlight,
		RunningTaskIDs:  r.exec.RunningTaskIDs(),
	}
	var resp protocol.AgentHeartbeatResponse
	if err := doJSON(ctx, r.httpCli, http.MethodPost, r.cfg.ConsoleURL+"/api/v1/agent/heartbeat", r.token, hb, &resp); err != nil {
		if r.logger != nil && ctx.Err() == nil {
			r.logger.WarnContext(ctx, "heartbeat failed", "error", err)
		}
		return
	}
	if resp.PolicyRevision > 0 {
		r.mu.Lock()
		localRev := r.policyRevision
		r.mu.Unlock()
		if resp.PolicyRevision > localRev && r.logger != nil {
			r.logger.InfoContext(ctx, "console reports newer policy revision", "local_revision", localRev, "server_revision", resp.PolicyRevision)
		}
	}
	_ = time.Since(start)
}

func (r *Runner) runStreamOnce(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.ConsoleURL+"/api/v1/agent/stream", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("X-Graft-Protocol", protocol.ProtocolVersion)
	req.Header.Set("X-Graft-Client-Version", r.version)
	r.mu.Lock()
	if r.lastID != "" {
		req.Header.Set("Last-Event-ID", r.lastID)
	}
	r.mu.Unlock()

	resp, err := r.sseCli.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("stream returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if r.logger != nil {
		r.logger.InfoContext(ctx, "connected to graft-console", "console_url", r.cfg.ConsoleURL, "sandbox_tier", string(r.exec.SandboxTier()))
	}

	reader := protocol.NewSSEReader(resp.Body)
	for {
		ev, err := reader.Next()
		if err != nil {
			return err
		}
		if ev.ID != "" {
			r.mu.Lock()
			r.lastID = ev.ID
			r.mu.Unlock()
		}
		switch ev.Event {
		case protocol.EventPing:
		case protocol.EventToolCall:
			var call protocol.CallRequest
			if err := json.Unmarshal([]byte(ev.Data), &call); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "malformed tool_call payload", "error", err)
				}
				continue
			}
			if err := protocol.ValidateCallID(call.CallID); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "rejecting tool_call with invalid call_id", "error", err)
				}
				continue
			}
			if call.AgentID != "" && r.cfg.AgentID != "" && call.AgentID != r.cfg.AgentID {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "rejecting tool_call addressed to another agent", "call_id", call.CallID, "target_agent_id", call.AgentID)
				}
				continue
			}
			select {
			case r.callSem <- struct{}{}:
				r.callWG.Add(1)
				go func(c protocol.CallRequest) {
					defer r.callWG.Done()
					defer func() { <-r.callSem }()
					r.handleToolCall(ctx, c)
				}(call)
			default:
				if r.logger != nil {
					r.logger.WarnContext(ctx, "rejecting tool_call: concurrency limit reached", "call_id", call.CallID)
				}
				select {
				case r.rejectSem <- struct{}{}:
					r.callWG.Add(1)
					go func(callID string) {
						defer r.callWG.Done()
						defer func() { <-r.rejectSem }()
						escaped := url.PathEscape(callID)
						_ = doJSON(ctx, r.httpCli, http.MethodPost, r.cfg.ConsoleURL+"/api/v1/agent/calls/"+escaped+"/result", r.token, protocol.CallResult{
							Text:      "agent busy: maximum concurrent tool calls reached",
							IsError:   true,
							ErrorCode: protocol.ErrCodeAgentDenied,
						}, nil)
					}(call.CallID)
				default:
				}
			}
		case protocol.EventCallCancel:
			var cancelEv protocol.CallCancelEvent
			if err := json.Unmarshal([]byte(ev.Data), &cancelEv); err != nil {
				continue
			}
			r.cancelCall(cancelEv.CallID)
		case protocol.EventPolicySync:
			var doc protocol.PolicyDocument
			if err := json.Unmarshal([]byte(ev.Data), &doc); err != nil {
				if r.logger != nil {
					r.logger.WarnContext(ctx, "malformed policy_sync payload", "error", err)
				}
				continue
			}
			r.applyPolicySync(ctx, doc)
		}
	}
}

func (r *Runner) applyPolicySync(ctx context.Context, doc protocol.PolicyDocument) {
	if doc.Revision <= 0 {
		if r.logger != nil {
			r.logger.WarnContext(ctx, "ignoring policy_sync with non-positive revision", "revision", doc.Revision)
		}
		return
	}
	r.mu.Lock()
	if r.lastPolicy != nil && doc.Revision <= r.policyRevision {
		r.mu.Unlock()
		return
	}
	stored := clonePolicyDocument(doc)
	callbackCopy := clonePolicyDocument(doc)
	r.lastPolicy = &stored
	r.policyRevision = doc.Revision
	fn := r.onPolicySync
	r.mu.Unlock()

	if act := r.getActivity(); act != nil {
		if recErr := act.RecordOperation(OperationRecord{
			Event:   "policy_sync",
			AgentID: r.cfg.AgentID,
			Action:  fmt.Sprintf("revision=%d mode=%s", doc.Revision, doc.DefaultMode),
			Status:  "ok",
		}); recErr != nil && r.logger != nil {
			r.logger.WarnContext(ctx, "failed to record policy_sync audit event", "revision", doc.Revision, "error", recErr)
		}
	}
	if r.logger != nil {
		r.logger.InfoContext(ctx, "synced policy document from console", "revision", doc.Revision, "default_mode", doc.DefaultMode)
	}
	if fn != nil {
		fn(callbackCopy)
	}
}

func (r *Runner) handleToolCall(parentCtx context.Context, call protocol.CallRequest) {
	started := time.Now()
	callCtx, cancel := context.WithCancel(parentCtx)
	r.mu.Lock()
	if _, exists := r.inFlight[call.CallID]; exists {
		r.mu.Unlock()
		cancel()
		if r.logger != nil {
			r.logger.WarnContext(parentCtx, "ignoring duplicate in-flight call_id", "call_id", call.CallID)
		}
		return
	}
	r.inFlight[call.CallID] = cancel
	r.mu.Unlock()
	defer func() {
		cancel()
		r.mu.Lock()
		delete(r.inFlight, call.CallID)
		r.mu.Unlock()
	}()

	escapedCallID := url.PathEscape(call.CallID)

	// Fast ack before invoking tool logic.
	_ = doJSON(callCtx, r.httpCli, http.MethodPost, r.cfg.ConsoleURL+"/api/v1/agent/calls/"+escapedCallID+"/ack", r.token, protocol.CallAckRequest{
		AcceptedAt: time.Now().UnixMilli(),
	}, nil)

	var seq int64
	var chunkMu sync.Mutex
	emitChunk := func(stream, data string) {
		if data == "" {
			return
		}
		data = truncateTailUTF8(data, protocol.MaxChunkBytes)
		chunkMu.Lock()
		s := seq
		seq++
		chunkMu.Unlock()
		_ = doJSON(callCtx, r.httpCli, http.MethodPost, r.cfg.ConsoleURL+"/api/v1/agent/calls/"+escapedCallID+"/chunk", r.token, protocol.CallChunkRequest{
			Seq:    s,
			Stream: stream,
			Data:   data,
		}, nil)
	}

	res := r.exec.Execute(callCtx, call, emitChunk)
	durationMS := time.Since(started).Milliseconds()
	errCode := string(res.ErrorCode)
	if errCode == "" {
		errCode = res.Telemetry.ErrorCode
	}
	if act := r.getActivity(); act != nil {
		status := "completed"
		if res.ErrorCode == protocol.ErrCodeKilled {
			status = "killed"
		} else if res.IsError {
			status = "error"
		}
		wsID := res.Telemetry.WorkspaceID
		if wsID == "" {
			if raw, ok := call.Arguments["workspace_id"].(string); ok {
				wsID = raw
			}
		}
		var rawArgsJSON string
		if len(call.Arguments) > 0 {
			if b, mErr := json.Marshal(call.Arguments); mErr == nil {
				rawArgsJSON = string(b)
			}
		}
		if recErr := act.RecordOperation(OperationRecord{
			Event:         "tool_call",
			CallID:        call.CallID,
			SessionID:     call.SessionID,
			AgentID:       r.cfg.AgentID,
			WorkspaceID:   wsID,
			Repo:          res.Telemetry.Repo,
			Tool:          call.Tool,
			Action:        res.Telemetry.Action,
			RiskTier:      call.RiskTier,
			SandboxTier:   string(r.exec.SandboxTier()),
			Status:        status,
			IsError:       res.IsError,
			ErrorCode:     errCode,
			ExitCode:      res.Telemetry.ExitCode,
			DurationMS:    durationMS,
			ArgvPreview:   ExtractArgvPreview(call.Arguments, act.redactor),
			ArgsPreview:   FormatArgsPreview(call.Arguments, act.redactor, act.payloadLimit()),
			ResultPreview: res.Text,
			AccessedPaths: res.Telemetry.AccessedPaths,
			RawArgsJSON:   rawArgsJSON,
			RawResultJSON: res.Text,
		}); recErr != nil && r.logger != nil {
			r.logger.WarnContext(parentCtx, "failed to record local audit operation", "call_id", call.CallID, "tool", call.Tool, "error", recErr)
		}
	}
	if r.logger != nil {
		level := slog.LevelInfo
		status := "completed"
		if res.ErrorCode == protocol.ErrCodeKilled {
			status = "killed"
			level = slog.LevelWarn
		} else if res.IsError {
			status = "error"
			level = slog.LevelWarn
		}
		r.logger.Log(parentCtx, level, "tool call finished",
			"call_id", call.CallID,
			"tool", call.Tool,
			"status", status,
			"duration_ms", durationMS,
			"error_code", errCode,
		)
	}
	res.Text = truncateHeadWithSuffixUTF8(res.Text, protocol.MaxResultTextBytes, "\n...[truncated by agent]")
	if vErr := protocol.ValidateResult(res); vErr != nil {
		res = protocol.CallResult{
			Text:      truncateHeadWithSuffixUTF8("agent sanitized invalid tool result: "+vErr.Error(), protocol.MaxResultTextBytes, "..."),
			IsError:   true,
			ErrorCode: protocol.ErrCodeAgentDenied,
		}
	}
	if err := doJSON(parentCtx, r.httpCli, http.MethodPost, r.cfg.ConsoleURL+"/api/v1/agent/calls/"+escapedCallID+"/result", r.token, res, nil); err != nil && r.logger != nil {
		r.logger.WarnContext(parentCtx, "failed to submit call result", "call_id", call.CallID, "error", err)
	}
}

func (r *Runner) cancelCall(callID string) {
	r.mu.Lock()
	cancel := r.inFlight[callID]
	r.mu.Unlock()
	if cancel != nil {
		cancel()
		if act := r.getActivity(); act != nil {
			if recErr := act.RecordOperation(OperationRecord{
				Event:   "call_cancel",
				CallID:  callID,
				AgentID: r.cfg.AgentID,
				Status:  "killed",
			}); recErr != nil && r.logger != nil {
				r.logger.Warn("failed to record call_cancel audit event", "call_id", callID, "error", recErr)
			}
		}
		if r.logger != nil {
			r.logger.Info("canceled in-flight tool call", "call_id", callID)
		}
	}
}

func (r *Runner) cancelAllInFlight() {
	r.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(r.inFlight))
	for _, fn := range r.inFlight {
		cancels = append(cancels, fn)
	}
	r.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}
