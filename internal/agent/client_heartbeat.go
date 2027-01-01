package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/deviceauth"
	"github.com/dervgen/solum/core/diskfree"
)

// Run blocks until ctx is canceled, maintaining heartbeat, netmon, and reconnecting SSE
// with jittered exponential backoff and read-idle watchdog protection.
func (r *Runner) Run(ctx context.Context) error {
	runCtx, runCancel := context.WithCancel(ctx)
	r.mu.Lock()
	r.runCtx = runCtx
	r.mu.Unlock()
	hbDone := make(chan struct{})
	safeGo("heartbeat_loop", r.logger, r.panicCallback(), func() {
		defer close(hbDone)
		r.heartbeatLoop(runCtx)
	})
	nmDone := make(chan struct{})
	safeGo("netmon_loop", r.logger, r.panicCallback(), func() {
		defer close(nmDone)
		r.netmonLoop(runCtx)
	})
	defer func() {
		runCancel()
		if r.deps != nil {
			r.deps.Stop()
		}
		if r.rtc != nil {
			r.rtc.Close()
		}
		r.cancelAllInFlight()
		<-hbDone
		<-nmDone
		r.callWG.Wait()
	}()

	for {
		if runCtx.Err() != nil {
			return ctx.Err()
		}
		clk := r.getClock()
		connectedAt, err := r.runStreamOnce(runCtx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if deviceauth.IsFatalAuthError(err) {
			if r.logger != nil {
				r.logger.ErrorContext(runCtx, "agent SSE stream rejected with fatal auth or quota error; stopping reconnect loop", "error", err)
			}
			return err
		}
		if !connectedAt.IsZero() && clk.Since(connectedAt) >= r.getHealthyResetWindow() {
			r.bo.Reset()
		}
		delay := r.bo.Next()
		if r.logger != nil {
			r.logger.WarnContext(runCtx, "agent SSE stream disconnected; reconnecting", "error", err, "backoff", delay.String())
		}
		timer := clk.NewTimer(delay)
		select {
		case <-runCtx.Done():
			timer.Stop()
			return ctx.Err()
		case <-r.reconnectKick:
			timer.Stop()
		case <-timer.C():
		}
	}
}

func (r *Runner) netmonLoop(ctx context.Context) {
	interval := r.getNetmonInterval()
	if interval <= 0 {
		return
	}
	prevFP := networkFingerprint()
	prevWall := r.getClock().Now()
	ticker := r.getClock().NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			curWall := r.getClock().Now()
			curFP := networkFingerprint()
			wake := detectWallClockJump(prevWall, curWall, 15*time.Second)
			ipChanged := prevFP != "" && curFP != "" && curFP != prevFP
			prevWall = curWall
			prevFP = curFP
			if wake || ipChanged {
				if r.logger != nil {
					r.logger.InfoContext(ctx, "network or wake change detected; probing SSE stream", "wake", wake, "ip_changed", ipChanged)
				}
				select {
				case r.reconnectKick <- struct{}{}:
				default:
				}
			}
		}
	}
}

func (r *Runner) heartbeatLoop(ctx context.Context) {
	r.sendHeartbeat(ctx)
	ticker := r.getClock().NewTicker(protocol.DefaultHeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.heartbeatKick:
			r.sendHeartbeat(ctx)
		case <-ticker.C():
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

	r.mu.Lock()
	localRev := r.policyRevision
	appliedCfgRev := r.appliedConfigRev
	pendingRestart := append([]string(nil), r.pendingRestartFields...)
	sealingPub := r.sealingPubkey
	hasBwrap := r.hasBwrap
	gitStore := r.gitStore
	cfgSnap := r.cfg
	hasCfgHandlers := r.onConfigSync != nil
	hasSecHandler := r.onSecretPush != nil
	remoteViewEnabled := cfgSnap.RemoteViewEnabled()
	r.mu.Unlock()

	projects := make([]protocol.ProjectSummary, 0, len(cfgSnap.Projects))
	for _, p := range cfgSnap.Projects {
		projects = append(projects, protocol.ProjectSummary{
			Alias:       p.Alias,
			DefaultMode: p.DefaultMode,
			DirectMount: p.CheckoutStrategy == "direct",
		})
	}
	var activePlugins []string
	var pluginTools []protocol.PluginToolSummary
	r.mu.Lock()
	ph := r.plugins
	r.mu.Unlock()
	if ph != nil {
		activePlugins = ph.EnabledNames()
		pluginTools = ph.ToolsSummary()
	}
	effectiveProfiles := cfgSnap.CommandProfiles
	if cfgSnap.CommandProfiles == nil {
		effectiveProfiles = tools.DefaultEnabledProfileIDs()
	}
	allowRemoteCfg := cfgSnap.Capabilities.AllowRemoteConfig && hasCfgHandlers
	var snapJSON string
	if allowRemoteCfg {
		snap := BuildConfigSnapshot(cfgSnap, gitStore, hasBwrap, sealingPub, appliedCfgRev, pendingRestart)
		if rawSnap, mErr := json.Marshal(snap); mErr == nil && len(rawSnap) <= 64*1024 {
			snapJSON = string(rawSnap)
		}
	}
	var freeDisk uint64
	if strings.TrimSpace(cfgSnap.DataDir) != "" {
		if avail, dErr := diskfree.AvailableBytes(cfgSnap.DataDir); dErr == nil {
			freeDisk = avail
		}
	}
	capsExt := []string{
		protocol.CapSSEHelloV1,
		protocol.CapPolicyPullV1,
		protocol.CapTaskKillV1,
		protocol.CapTokenRotateV1,
		protocol.CapHealthReportV1,
		protocol.CapAuthKeyV1,
		protocol.CapDepHealthV1,
		protocol.CapDiagProbeV1,
	}
	r.mu.Lock()
	drainFn := r.incidentDrainFn
	ackFn := r.incidentAckFn
	wsFn := r.workerStatusFn
	r.mu.Unlock()
	if drainFn != nil {
		capsExt = append(capsExt, protocol.CapIncidentSyncV1)
	}
	if wsFn != nil {
		capsExt = append(capsExt, protocol.CapSupervisedWorkerV1)
	}
	var recentInc []protocol.AgentIncident
	if drainFn != nil {
		recentInc = drainFn(protocol.MaxIncidentsPerHeartbeat)
	}
	var workerStat *protocol.WorkerStatus
	if wsFn != nil {
		workerStat = wsFn()
	}
	r.syncDiskHealthSample(freeDisk, cfgSnap.Resources)
	var depSnap map[string]protocol.DependencyHealth
	if r.deps != nil {
		depSnap = r.deps.Snapshot()
	}
	if cfgSnap.Capabilities.AllowGitLab {
		capsExt = append(capsExt, protocol.CapGitLabBridgeV1)
	}
	if allowRemoteCfg {
		capsExt = append(capsExt,
			protocol.CapRemoteConfigReadV1,
			protocol.CapRemoteConfigApplyV1,
			protocol.CapConfigProposalV1,
		)
	}
	if remoteViewEnabled {
		capsExt = append(capsExt, protocol.CapWebRTCViewV1)
	} else {
		capsExt = append(capsExt, protocol.CapWebRTCViewDisabled)
	}
	advPub := ""
	if cfgSnap.Capabilities.AllowRemoteConfig && hasSecHandler && sealingPub != "" {
		capsExt = append(capsExt, protocol.CapSecretIntakeE2EV1)
		advPub = sealingPub
	}
	r.mu.Lock()
	if r.hwCache == nil {
		r.hwCache = NewHardwareCache()
	}
	hwCache := r.hwCache
	updateStateDir := r.remoteStateDir
	onServerCaps := r.onServerCaps
	actionDescFn := r.actionDescFn
	r.mu.Unlock()
	updateStatus := loadUpdateStatusSummary(updateStateDir, cfgSnap.DataDir, r.version)
	var actionDescs []protocol.ActionDescriptor
	if actionDescFn != nil {
		actionDescs = protocol.SanitizeActionDescriptors(actionDescFn())
	}
	auditDBPath := ""
	if r.activity != nil {
		auditDBPath = r.activity.DBPath()
	}
	if auditDBPath == "" {
		auditDBPath = filepath.Join(DefaultLogsDir(cfgSnap), "agent.db")
	}
	auditDBBytes := MeasureAuditDBBytes(auditDBPath)
	r.syncAuditDBSizeHealth(auditDBBytes)
	hb := protocol.AgentHeartbeatRequest{
		Name:                cfgSnap.AgentName,
		Version:             r.version,
		SandboxTier:         r.exec.SandboxTier(),
		MaxMode:             cfgSnap.MaxMode,
		Capabilities:        cfgSnap.Capabilities.AgentCapabilities,
		MCPScopes:           cfgSnap.Capabilities.EffectiveMCPScopePolicy(),
		AllowedCommands:     cfgSnap.AllowedCommands,
		CommandProfiles:     effectiveProfiles,
		Plugins:             activePlugins,
		PluginTools:         pluginTools,
		ActionDescriptors:   actionDescs,
		Projects:            projects,
		Workspaces:          r.exec.Workspaces(),
		Labels:              cfgSnap.Labels,
		NodeLabels:          cloneStringMap(cfgSnap.NodeLabels),
		HardwareSummary:     hwCache.Get(ctx),
		InFlightCallIDs:     inFlight,
		RunningTaskIDs:      r.exec.RunningTaskIDs(),
		FreeDiskBytes:       freeDisk,
		AuditDBBytes:        auditDBBytes,
		DisconnectCause:     r.getDisconnectCause(),
		RTTMillis:           r.rttMS.Load(),
		ClockSkewMS:         r.clockSkewMS.Load(),
		CapVer:              protocol.CapVerCurrent,
		CapabilitiesExt:     capsExt,
		HealthCodes:         r.HealthWarnings(),
		RunState:            r.CurrentRunState(),
		HealthSnapshot:      r.healthSnapshotItems(),
		Dependencies:        depSnap,
		WorkerStatus:        workerStat,
		UpdateStatus:        updateStatus,
		RecentIncidents:     recentInc,
		LocalPolicyRevision: localRev,
		SealingPubkey:       advPub,
		AppliedConfigRev:    appliedCfgRev,
		ConfigSnapshotJSON:  snapJSON,
	}
	tSend := time.Now().UTC()
	var resp protocol.AgentHeartbeatResponse
	if err := doJSON(ctx, r.httpCli, http.MethodPost, cfgSnap.ConsoleURL+"/api/v1/agent/heartbeat", r.getToken(), hb, &resp); err != nil {
		if strings.Contains(err.Error(), "captive portal") {
			r.setHealthWarning("captive-portal")
		} else {
			r.setHealthWarning("console-unreachable")
		}
		if r.deps != nil {
			r.deps.RecordFailure(toolspec.DomainConsoleHTTP, toolspec.ClassifyTransportError(toolspec.DomainConsoleHTTP, err))
		}
		if r.logger != nil && ctx.Err() == nil {
			r.logger.WarnContext(ctx, "heartbeat failed", "error", err)
		}
		return
	}
	if r.deps != nil {
		r.deps.RecordSuccess(toolspec.DomainConsoleHTTP)
	}
	if len(resp.AckedIncidentIDs) > 0 && ackFn != nil {
		ackFn(resp.AckedIncidentIDs)
	}
	rtt := time.Since(tSend)
	prevRTT := r.rttMS.Load()
	curRTT := rtt.Milliseconds()
	if prevRTT > 0 {
		curRTT = (prevRTT*3 + curRTT) / 4
	}
	r.rttMS.Store(curRTT)
	r.clearHealthWarning("console-unreachable")
	r.clearHealthWarning("captive-portal")
	if !resp.ServerTime.IsZero() {
		midpoint := tSend.Add(rtt / 2)
		r.updateClockSkew(resp.ServerTime.Sub(midpoint))
	}
	r.updateTokenExpiry(resp.TokenExpiresAt, resp.RotateTokenRecommended)
	if resp.RotateTokenRecommended {
		r.maybeAutoRotateToken(ctx)
	}
	if resp.PolicyRevision > 0 {
		r.mu.Lock()
		localRev = r.policyRevision
		r.mu.Unlock()
		if resp.PolicyRevision > localRev {
			if r.logger != nil {
				r.logger.InfoContext(ctx, "console reports newer policy revision", "local_revision", localRev, "server_revision", resp.PolicyRevision)
			}
			r.pullPolicy(ctx, localRev)
		}
	}
	if hasCfgHandlers && resp.DesiredConfigRev > 0 && resp.DesiredConfigRev > r.AppliedConfigRevision() {
		r.pullDesiredConfig(ctx, r.AppliedConfigRevision())
	}
	if len(resp.ServerCaps) > 0 {
		if paused, _ := resp.ServerCaps["update_paused"].(bool); paused && r.logger != nil {
			pausedVer, _ := resp.ServerCaps["update_paused_version"].(string)
			r.logger.WarnContext(ctx, "console paused automatic update rollout via canary circuit breaker",
				"paused_version", pausedVer,
			)
		}
		r.mu.Lock()
		r.hadServerCaps = true
		r.mu.Unlock()
		if onServerCaps != nil {
			onServerCaps(maps.Clone(resp.ServerCaps))
		}
	} else if onServerCaps != nil {
		r.mu.Lock()
		prevHad := r.hadServerCaps
		r.hadServerCaps = false
		r.mu.Unlock()
		if prevHad {
			onServerCaps(map[string]any{})
		}
	}
}

func appendUniqueRestartFields(existing, incoming []string) []string {
	if len(incoming) == 0 {
		return existing
	}
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, f := range existing {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if _, ok := seen[f]; !ok {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	for _, f := range incoming {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if _, ok := seen[f]; !ok {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	return out
}

func (r *Runner) applyConfigSyncEvent(ctx context.Context, cfgEv protocol.ConfigSyncEvent, cfgFn func(context.Context, protocol.ConfigSyncEvent) protocol.ConfigAckRequest, consoleURL string, asyncAck bool) {
	var ack protocol.ConfigAckRequest
	panicked, fp := safeCall("config_sync", r.logger, r.panicCallback(), func() {
		ack = cfgFn(ctx, cfgEv)
	})
	if panicked {
		ack = protocol.ConfigAckRequest{
			Revision:  cfgEv.Revision,
			Status:    "rejected",
			ErrorCode: string(toolspec.ErrCodeInternalPanic),
			Error:     "internal panic recovered: " + fp,
		}
	}
	if ack.Status == "applied" || ack.Status == "pending_restart" {
		r.mu.Lock()
		if cfgEv.Revision > r.appliedConfigRev {
			r.appliedConfigRev = cfgEv.Revision
		}
		if len(ack.RestartRequiredFields) > 0 {
			r.pendingRestartFields = appendUniqueRestartFields(r.pendingRestartFields, ack.RestartRequiredFields)
		}
		r.mu.Unlock()
		r.PersistRemoteConfigState()
	}
	postAck := func() {
		if err := doJSON(ctx, r.httpCli, http.MethodPost, consoleURL+"/api/v1/agent/config/ack", r.getToken(), ack, nil); err != nil && r.logger != nil && ctx.Err() == nil {
			r.logger.WarnContext(ctx, "config ack POST failed", "revision", ack.Revision, "status", ack.Status, "error", err)
		}
	}
	if asyncAck {
		r.callWG.Add(1)
		safeGo("config_ack", r.logger, r.panicCallback(), func() {
			defer r.callWG.Done()
			postAck()
		})
		return
	}
	postAck()
}

func (r *Runner) pullDesiredConfig(ctx context.Context, sinceRev int64) {
	if !r.cfgPullInFlight.CompareAndSwap(false, true) {
		return
	}
	defer r.cfgPullInFlight.Store(false)
	r.mu.Lock()
	cfgFn := r.onConfigSync
	consoleURL := r.cfg.ConsoleURL
	r.mu.Unlock()
	if cfgFn == nil || consoleURL == "" {
		return
	}
	endpoint := consoleURL + "/api/v1/agent/config/desired"
	if sinceRev > 0 {
		endpoint += "?since_revision=" + strconv.FormatInt(sinceRev, 10)
	}
	var res struct {
		Events []protocol.ConfigSyncEvent `json:"events"`
	}
	if err := doJSON(ctx, r.httpCli, http.MethodGet, endpoint, r.getToken(), nil, &res); err != nil {
		if r.logger != nil && ctx.Err() == nil {
			r.logger.WarnContext(ctx, "desired config pull failed", "since_revision", sinceRev, "error", err)
		}
		return
	}
	for _, ev := range res.Events {
		if ev.Revision <= r.AppliedConfigRevision() {
			continue
		}
		r.cfgSyncMu.Lock()
		r.applyConfigSyncEvent(ctx, ev, cfgFn, consoleURL, false)
		r.cfgSyncMu.Unlock()
	}
}

func (r *Runner) updateClockSkew(skew time.Duration) {
	r.clockSkewMS.Store(skew.Milliseconds())
	absSkew := skew
	if absSkew < 0 {
		absSkew = -absSkew
	}
	if absSkew > clockSkewWarnThreshold {
		r.setHealthWarning("clock-skew")
	} else {
		r.clearHealthWarning("clock-skew")
	}
}

func (r *Runner) pullPolicy(ctx context.Context, sinceRev int64) {
	if !r.pullInFlight.CompareAndSwap(false, true) {
		return
	}
	defer r.pullInFlight.Store(false)
	endpoint := r.cfgSnapshot().ConsoleURL + "/api/v1/agent/policy"
	if sinceRev > 0 {
		endpoint += "?since_revision=" + strconv.FormatInt(sinceRev, 10)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+r.getToken())
	req.Header.Set("X-Graft-Protocol", protocol.ProtocolVersion)
	req.Header.Set(protocol.HeaderCapVer, strconv.Itoa(protocol.CapVerCurrent))
	resp, err := r.httpCli.Do(req)
	if err != nil {
		r.setHealthWarning("policy-stale")
		if r.logger != nil && ctx.Err() == nil {
			r.logger.WarnContext(ctx, "policy pull failed", "error", err)
		}
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified {
		r.clearHealthWarning("policy-stale")
		return
	}
	data, rErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if rErr != nil {
		r.setHealthWarning("policy-stale")
		return
	}
	if resp.StatusCode == http.StatusOK && looksLikeCaptivePortal(resp.Header.Get("Content-Type"), data) {
		r.setHealthWarning("captive-portal")
		return
	}
	if resp.StatusCode != http.StatusOK {
		r.setHealthWarning("policy-stale")
		return
	}
	var doc protocol.PolicyDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		r.setHealthWarning("policy-stale")
		return
	}
	if err := protocol.ValidatePolicyDocument(doc); err != nil {
		r.setHealthWarning("policy-stale")
		return
	}
	r.clearHealthWarning("policy-stale")
	r.applyPolicySync(ctx, doc)
}

// syncDiskHealthSample updates local_env:disk dependency health and activates, refreshes, or
// clears the disk-soft-low warning from a live freeDisk sample. Activating disk-soft-low on
// the rising edge (< 10 GiB) triggers SandboxManager's OnCodeActivated -> TriggerAutoGC hook
// immediately instead of waiting for the next periodic auto-GC interval, while subsequent
// samples refresh the live GiB and tiered backoff grace message without re-triggering auto-GC.
func (r *Runner) syncDiskHealthSample(freeDisk uint64, resCfg ResourceConfig) {
	if freeDisk == 0 {
		return
	}
	if r.deps != nil {
		if freeDisk < 100*1024*1024 {
			r.deps.Set(toolspec.DomainLocalEnv+":disk", protocol.DependencyHealth{
				Status:        "degraded",
				ErrorClass:    toolspec.ErrClassUnknown,
				FreeDiskBytes: freeDisk,
			})
		} else {
			r.deps.RecordSuccess(toolspec.DomainLocalEnv + ":disk")
		}
	}
	r.mu.Lock()
	ht := r.healthTracker
	usageFn := r.graftStorageUsageFn
	r.mu.Unlock()
	if ht == nil {
		return
	}
	if freeDisk >= defaultSoftDiskFreeBytes {
		ht.Clear(healthCodeDiskSoftLow)
		return
	}
	var msg string
	if usageFn != nil {
		usedBytes, lastReclaimed := usageFn()
		msg = formatDiskSoftLowWarningWithUsage(freeDisk, resCfg.EffectiveLRUActiveGrace(), usedBytes, lastReclaimed)
	} else {
		msg = formatDiskSoftLowWarning(freeDisk, resCfg.EffectiveLRUActiveGrace())
	}
	ht.SetWithSeverity(
		healthCodeDiskSoftLow,
		"warn",
		msg,
	)
}

// SetGraftStorageUsageProvider registers a callback returning managed graft storage bytes and
// last Auto-GC reclaimed bytes so periodic disk health samples retain external host disk pressure wording.
func (r *Runner) SetGraftStorageUsageProvider(fn func() (usedBytes, lastReclaimedBytes int64)) {
	r.mu.Lock()
	r.graftStorageUsageFn = fn
	r.mu.Unlock()
}

func (r *Runner) setDisconnectCause(cause string) {
	r.mu.Lock()
	r.lastDisconnectCause = strings.TrimSpace(cause)
	r.mu.Unlock()
}

func (r *Runner) getDisconnectCause() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastDisconnectCause
}

func (r *Runner) syncAuditDBSizeHealth(auditDBBytes int64) {
	r.mu.Lock()
	ht := r.healthTracker
	r.mu.Unlock()
	if ht == nil {
		return
	}
	if auditDBBytes < protocol.DefaultAuditDBWarnBytes {
		ht.Clear(protocol.HealthAuditDBLarge)
		return
	}
	ht.SetWithSeverity(
		protocol.HealthAuditDBLarge,
		"warn",
		fmt.Sprintf("local audit DB (agent.db + WAL + SHM) is %.1f MiB (approaching 128 MiB cap; prune or vacuum recommended)", float64(auditDBBytes)/float64(1<<20)),
	)
}
