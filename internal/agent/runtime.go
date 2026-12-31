package agent

import (
	"context"
	"crypto/ecdh"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

// RuntimeOptions configures shared agent runtime construction for CLI run, daemon,
// and in-process Electron TunnelManager execution.
type RuntimeOptions struct {
	Activity        *ActivityStore
	Redactor        *redact.Redactor
	Logger          *slog.Logger
	ApprovalHandler func(context.Context, protocol.CallRequest, *PermissionRule) bool
	OnPolicySync    func(protocol.PolicyDocument)
	ConfigPath      string
	Token           string
	Version         string
	Config          Config
	HasBwrap        bool
	ReapOnShutdown  bool
}

// Runtime holds all initialized stores, bridges, plugins, and the outbound Runner.
type Runtime struct {
	Registry        *workspace.Registry
	Executor        *tools.Executor
	PluginHost      *PluginHost
	PluginLifecycle *PluginLifecycleManager
	Adapter         *ToolsExecutorAdapter
	Runner          *Runner
	CloudReaper     *remoterun.CloudLeaseReaper
	cloudLeaseStore *remoterun.SQLiteCloudLeaseStore
	reaperCancel    context.CancelFunc
	reaperDone      chan struct{}
	SealingPriv     *ecdh.PrivateKey
	StateDir        string
	Tier            protocol.SandboxTier
	SealingPubkey   string
	Bridges         RuntimeBridges
}

const reaperShutdownWaitTimeout = 25 * time.Second

// Close shuts down plugins, cloud reaper, executor resources, and runtime bridges in reverse order.
func (rt *Runtime) Close() {
	if rt == nil {
		return
	}
	// P0-3: Cancel reaper and wait for ReapAllOnShutdown to finish before closing cloudLeaseStore and Bridges.
	if rt.reaperCancel != nil {
		rt.reaperCancel()
	}
	if rt.reaperDone != nil {
		timer := time.NewTimer(reaperShutdownWaitTimeout)
		select {
		case <-rt.reaperDone:
			timer.Stop()
		case <-timer.C:
		}
	}
	if rt.cloudLeaseStore != nil {
		_ = rt.cloudLeaseStore.Close()
	}
	if rt.PluginHost != nil {
		rt.PluginHost.Close()
	}
	if rt.Executor != nil {
		rt.Executor.Close()
	}
	rt.Bridges.Close()
}

// BuildRuntime constructs the local execution runtime shared across `run`, `daemon`,
// and `ui-api` managed tunnels. The caller owns `ctx` for plugin lifetimes and must call Close.
func BuildRuntime(ctx context.Context, opts RuntimeOptions) (*Runtime, error) {
	cfg := opts.Config
	if err := ValidateConfig(cfg); err != nil {
		return nil, fmt.Errorf("invalid agent config: %w", err)
	}
	maxMode, err := workspace.ParseMode(cfg.MaxMode)
	if err != nil {
		return nil, err
	}
	tier := DetectDefaultSandboxTier(cfg.AllowUnsandboxed, opts.HasBwrap)
	stateDir := filepath.Join(cfg.DataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	reg, err := workspace.NewPersistentRegistry(filepath.Join(stateDir, "workspaces.json"))
	if err != nil {
		return nil, err
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	redactor := opts.Redactor
	if redactor == nil {
		redactor = redact.NewRedactor()
		if opts.Token != "" {
			redactor.RegisterSecret(opts.Token)
		}
	}

	effectiveProfiles := cfg.CommandProfiles
	if cfg.CommandProfiles == nil {
		effectiveProfiles = tools.DefaultEnabledProfileIDs()
	}
	effectiveAllowed := cfg.AllowedCommands
	if cfg.AllowedCommands == nil {
		effectiveAllowed = tools.ResolveProfileCommands(effectiveProfiles, cfg.CustomCommands)
	}

	bridges, err := BuildRuntimeBridges(cfg, stateDir, reg, logger)
	if err != nil {
		return nil, err
	}
	if len(bridges.UnwiredCaps) > 0 {
		logger.Warn("some configured capabilities lack wired runtime bridges and will be reported disabled", "unwired", bridges.UnwiredCaps)
	}
	var ghRead, ghWrite *bool
	allowAnyGit := bridges.EffectiveCaps.AllowGitHub || bridges.EffectiveCaps.AllowGitLab
	if allowAnyGit {
		r := (bridges.EffectiveCaps.AllowGitHub && bridges.EffectiveCaps.AllowGitHubRead) || (bridges.EffectiveCaps.AllowGitLab && bridges.EffectiveCaps.AllowGitLabRead)
		w := (bridges.EffectiveCaps.AllowGitHub && bridges.EffectiveCaps.AllowGitHubWrite) || (bridges.EffectiveCaps.AllowGitLab && bridges.EffectiveCaps.AllowGitLabWrite)
		ghRead, ghWrite = &r, &w
	}

	leaseStore, err := tools.NewLeaseStore(filepath.Join(stateDir, "ws-leases.json"))
	if err != nil {
		bridges.Close()
		return nil, err
	}
	if pruned, pErr := leaseStore.PruneMissing(reg); pErr != nil {
		logger.Warn("failed to prune stale workspace session leases on startup", "error", pErr)
	} else if pruned > 0 {
		logger.Info("pruned orphaned workspace session leases on startup", "count", pruned)
	}

	actionTrustStore, tsErr := NewActionTrustStore(cfg.DataDir)
	if tsErr != nil {
		logger.Warn("failed to load trusted-actions.json; repo_script actions will remain untrusted", "error", tsErr)
	}
	actionBridge := &ActionBridge{
		DataDir:    cfg.DataDir,
		TrustStore: actionTrustStore,
		Activity:   opts.Activity,
		Registry:   reg,
	}

	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{
		Registry:                  reg,
		Notes:                     bridges.Notes,
		Fleets:                    bridges.Fleets,
		Fleet:                     bridges.Fleet,
		Reviews:                   bridges.Reviews,
		Forker:                    bridges.Forker,
		Workdirs:                  bridges.WorkdirsBridge,
		Sandbox:                   bridges.SandboxBridge,
		Actions:                   actionBridge,
		Redactor:                  redactor,
		LeaseStore:                leaseStore,
		MirrorLister:              bridges.MirrorLister,
		GitHub:                    bridges.GitHub,
		InitEnv:                   bridges.InitEnv,
		DevEnv:                    bridges.DevEnv,
		RemoteRunner:              bridges.RemoteRunner,
		MaxMode:                   maxMode,
		DataDir:                   cfg.DataDir,
		GomodCacheDir:             bridges.GomodCacheDir,
		ReadOnlyCaches:            bridges.ReadOnlyCaches,
		ManagedToolchainProvider:  bridges.ManagedToolchainProvider,
		AcquireCacheReadLock:      bridges.AcquireCacheReadLock,
		MaxExecConcurrency:        cfg.MaxExecConcurrency,
		DefaultCommandWaitSeconds: cfg.Resources.CommandTimeoutSeconds,
		SandboxTmpfsBytes:         int64(cfg.Resources.TmpfsMB) * 1024 * 1024,
		MaxMemoryBytes:            int64(cfg.Resources.MaxMemoryMB) * 1024 * 1024,
		MaxWorkspaceBytes:         int64(cfg.Resources.MaxDiskGB) * 1024 * 1024 * 1024,
		UnsafeNoSandbox:           cfg.AllowUnsandboxed,
		IsLoopbackListen:          IsLoopbackURL(cfg.ConsoleURL),
		AllowedCommands:           effectiveAllowed,
		CommandProfiles:           effectiveProfiles,
		CustomCommands:            cfg.CustomCommands,
		GlobalRulesProvider: func() *tools.GlobalRulesSummary {
			gr, grErr := LoadGlobalRulesSummary(cfg)
			if grErr != nil || gr == nil {
				return nil
			}
			return &tools.GlobalRulesSummary{
				Path:      gr.Path,
				Bytes:     gr.Bytes,
				Truncated: gr.Truncated,
				Content:   gr.Content,
			}
		},
		Capabilities: toolspec.CapabilityPolicy{
			AllowMCPFork:        bridges.EffectiveCaps.AllowFork,
			AllowMCPGitHub:      allowAnyGit,
			AllowMCPGitHubRead:  ghRead,
			AllowMCPGitHubWrite: ghWrite,
			AllowMCPInitEnv:     bridges.EffectiveCaps.AllowInitEnv,
			AllowMCPSSH:         bridges.EffectiveCaps.AllowSSH,
			AllowMCPColab:       bridges.EffectiveCaps.AllowColab,
			AllowMCPFleet:       bridges.EffectiveCaps.AllowFleet,
		},
		Logger: logger,
	})
	if err != nil {
		bridges.Close()
		return nil, err
	}
	if bridges.Workdirs != nil {
		bridges.Workdirs.SetRunningTaskChecker(execSvc.HasRunningTask)
	}
	if bridges.SandboxManager != nil {
		bridges.SandboxManager.SetRunningTaskChecker(execSvc.HasRunningTask)
		bridges.SandboxManager.StartAutoGC(ctx)
	} else if bridges.Workdirs != nil {
		bridges.Workdirs.StartAutoGC(ctx, defaultAutoGCInterval, execSvc.HasRunningTask)
	}

	pluginHost := NewPluginHost(redactor)
	pluginHost.SetDataDir(cfg.DataDir)
	if oauthStore, oaErr := NewPluginOAuthStore(cfg.DataDir, redactor); oaErr != nil {
		logger.Warn("failed to initialize plugin OAuth store", "error", oaErr)
	} else {
		pluginHost.SetOAuthStore(oauthStore)
	}
	if gr, grErr := LoadGlobalRulesSummary(cfg); grErr != nil {
		logger.Warn("failed to load user global AGENTS.md", "error", grErr)
	} else if gr != nil {
		logger.Info("loaded user global AGENTS.md", "path", gr.Path, "bytes", gr.Bytes, "truncated", gr.Truncated)
	}
	for id, pcfg := range cfg.Plugins {
		if !pcfg.Enabled {
			continue
		}
		descs, pErr := pluginHost.Start(ctx, id, pcfg)
		if pErr != nil {
			logger.Warn("failed to start optional plugin", "plugin", id, "error", pErr)
			continue
		}
		logger.Info("started local MCP plugin", "plugin", id, "tools", len(descs))
	}

	approvalFn := opts.ApprovalHandler
	if approvalFn == nil {
		approvalFn = func(_ context.Context, req protocol.CallRequest, rule *PermissionRule) bool {
			action, resource := "", ""
			if rule != nil {
				action, resource = rule.Action, rule.Resource
			}
			logger.Warn("local permission rule requires approval; denying in non-interactive mode", "tool", req.Tool, "rule_action", action, "rule_resource", resource)
			return false
		}
	}
	pluginLifecycle := &PluginLifecycleManager{
		ConfigPath: opts.ConfigPath,
		PluginHost: pluginHost,
		Logger:     logger,
		RecordAudit: func(action, pluginID, status string) {
			if opts.Activity != nil {
				_ = opts.Activity.RecordOperation(OperationRecord{
					Event:  "plugin_manage",
					Tool:   "plugin:" + pluginID,
					Action: action,
					Status: status,
				})
			}
		},
	}
	adapter := &ToolsExecutorAdapter{
		Executor:        execSvc,
		Registry:        reg,
		Workdirs:        bridges.Workdirs,
		Redactor:        redactor,
		PluginHost:      pluginHost,
		PluginLifecycle: pluginLifecycle,
		Permissions:     cfg.Permissions,
		MCPScopes:       cfg.Capabilities.EffectiveMCPScopePolicy(),
		ApprovalHandler: approvalFn,
		SandboxKind:     tier,
	}

	runnerCfg := cfg
	runnerCfg.Capabilities.AgentCapabilities = bridges.EffectiveCaps
	runner, err := NewRunner(runnerCfg, opts.Token, opts.Version, adapter, logger)
	if err != nil {
		pluginHost.Close()
		execSvc.Close()
		bridges.Close()
		return nil, err
	}
	if opts.Activity != nil {
		runner.SetActivityStore(opts.Activity)
	}
	runner.SetPluginHost(pluginHost)
	runner.SetActionDescriptorsProvider(actionBridge.SanitizedDescriptors)
	if actionTrustStore != nil {
		actionTrustStore.SetOnChange(func() {
			runner.TriggerHeartbeat()
		})
	}
	pluginLifecycle.OnPluginsChanged = func(nextCfg Config) {
		runnerNext := nextCfg
		runnerNext.Capabilities.AgentCapabilities = bridges.EffectiveCaps
		runner.UpdateConfigSnapshot(runnerNext)
		runner.TriggerHeartbeat()
	}
	if bridges.SandboxManager != nil {
		bridges.SandboxManager.SetHealthTracker(runner.HealthTracker())
		cfgPath := strings.TrimSpace(opts.ConfigPath)
		bridges.SandboxManager.SetApplyLimitsHandler(func(nextRes ResourceConfig) (ResourceConfig, error) {
			if cfgPath != "" {
				curCfg, lErr := LoadConfig(cfgPath)
				if lErr != nil {
					return ResourceConfig{}, lErr
				}
				curCfg.Resources.MaxWorkspaces = nextRes.MaxWorkspaces
				curCfg.Resources.MaxWorkdirs = nextRes.MaxWorkdirs
				curCfg.Resources.WorkspaceTTLHours = nextRes.WorkspaceTTLHours
				curCfg.Resources.WorkspaceIdleTTLHours = nextRes.WorkspaceIdleTTLHours
				curCfg.Resources.AutoGCIntervalMinutes = nextRes.AutoGCIntervalMinutes
				if nextRes.LRUActiveGraceMinutes > 0 {
					curCfg.Resources.LRUActiveGraceMinutes = nextRes.LRUActiveGraceMinutes
				}
				curCfg.Resources.AutoCleanupMergedPR = nextRes.AutoCleanupMergedPR
				if vErr := ValidateConfig(curCfg); vErr != nil {
					return ResourceConfig{}, vErr
				}
				if sErr := SaveConfig(cfgPath, curCfg); sErr != nil {
					return ResourceConfig{}, sErr
				}
				bridges.ApplyResourceLimits(curCfg.Resources)
				runnerNext := curCfg
				runnerNext.Capabilities.AgentCapabilities = bridges.EffectiveCaps
				runner.UpdateConfigSnapshot(runnerNext)
				runner.TriggerHeartbeat()
				return curCfg.Resources, nil
			}
			bridges.ApplyResourceLimits(nextRes)
			return nextRes, nil
		})
	}
	if bridges.Workdirs != nil && bridges.SandboxManager == nil {
		bridges.Workdirs.SetHealthTracker(runner.HealthTracker())
	}
	runner.SetPolicyPath(filepath.Join(stateDir, "policy.json"))
	sealPriv, sealPub, sealErr := LoadOrCreateSealingKey(stateDir)
	if sealErr != nil {
		logger.Warn("failed to initialize X25519 sealing key; E2E secret intake disabled", "error", sealErr)
	}
	runner.SetRemoteConfigStateDir(stateDir)
	runner.SetRemoteConfigSupport(sealPub, opts.HasBwrap, bridges.GitHosts, nil, nil, nil)
	if opts.OnPolicySync != nil {
		runner.SetPolicySyncHandler(opts.OnPolicySync)
	} else {
		runner.SetPolicySyncHandler(func(doc protocol.PolicyDocument) {
			logger.Info("applied synced policy revision", "revision", doc.Revision, "default_mode", doc.DefaultMode, "rules", len(doc.CommandRules))
		})
	}
	var (
		cloudStore   *remoterun.SQLiteCloudLeaseStore
		cloudReaper  *remoterun.CloudLeaseReaper
		reaperCancel context.CancelFunc
		reaperDone   chan struct{}
	)
	if sharedDB := opts.Activity.DB(); sharedDB != nil || strings.TrimSpace(cfg.DataDir) != "" {
		var (
			cs    *remoterun.SQLiteCloudLeaseStore
			csErr error
		)
		if sharedDB != nil {
			cs, csErr = remoterun.NewSQLiteCloudLeaseStoreFromDB(sharedDB)
		} else {
			cs, csErr = remoterun.OpenSQLiteCloudLeaseStore(filepath.Join(DefaultLogsDir(cfg), auditDBFileName))
		}
		if csErr != nil {
			logger.Warn("failed to initialize SQLite cloud_leases ledger", "error", csErr)
		} else {
			cloudStore = cs
			providers := map[string]remoterun.CloudReapProvider{
				remoterun.CloudProviderGCP: remoterun.NewGCPCloudReapProvider(nil),
			}
			if rrStore, ok := bridges.RemoteRunner.(*remoterun.Store); ok && rrStore != nil {
				providers[remoterun.CloudProviderColab] = remoterun.CloudReapFunc(func(rCtx context.Context, lease remoterun.CloudLease) error {
					_, relErr := rrStore.ReleaseColabLease(rCtx, lease.LeaseID)
					return relErr
				})
			}
			cloudReaper = remoterun.NewCloudLeaseReaper(remoterun.CloudLeaseReaperConfig{
				Ledger:         cloudStore,
				Providers:      providers,
				Logger:         logger,
				ReapOnShutdown: opts.ReapOnShutdown,
				OnHealthWarning: func(code string, active bool) {
					if active {
						runner.setHealthWarning(code)
					} else {
						runner.clearHealthWarning(code)
					}
				},
			})
			reaperCtx, rCancel := context.WithCancel(ctx)
			reaperCancel = rCancel
			reaperDone = make(chan struct{})
			go func() {
				defer close(reaperDone)
				cloudReaper.Run(reaperCtx)
			}()
		}
	}

	// P1-9: Wire sanitized cloud readiness summary (gcp/colab/gdrive) with zero secrets.
	actionBridge.CloudReadinessFn = buildCloudReadinessFn(cfg, cloudStore, bridges)

	return &Runtime{
		StateDir:        stateDir,
		Tier:            tier,
		Registry:        reg,
		Bridges:         bridges,
		Executor:        execSvc,
		PluginHost:      pluginHost,
		PluginLifecycle: pluginLifecycle,
		Adapter:         adapter,
		Runner:          runner,
		CloudReaper:     cloudReaper,
		cloudLeaseStore: cloudStore,
		reaperCancel:    reaperCancel,
		reaperDone:      reaperDone,
		SealingPriv:     sealPriv,
		SealingPubkey:   sealPub,
	}, nil
}

func buildCloudReadinessFn(cfg Config, cloudStore *remoterun.SQLiteCloudLeaseStore, bridges RuntimeBridges) func(context.Context) map[string]any {
	return func(ctx context.Context) map[string]any {
		var gcpActive, colabActive int
		if cloudStore != nil {
			if leases, err := cloudStore.ListActiveCloudLeases(ctx, time.Now().UTC()); err == nil {
				for _, l := range leases {
					if l.Status != remoterun.CloudLeaseStatusActive {
						continue
					}
					switch l.Provider {
					case remoterun.CloudProviderGCP:
						gcpActive++
					case remoterun.CloudProviderColab:
						colabActive++
					}
				}
			}
		}

		gcpEnabled := cfg.Plugins["gcp"].Enabled
		colabEnabled := cfg.Plugins["colab"].Enabled || bridges.EffectiveCaps.AllowColab
		gdriveEnabled := cfg.Plugins["gdrive"].Enabled

		_, gcloudErr := exec.LookPath("gcloud")
		_, colabErr := exec.LookPath("colab")
		_, rcloneErr := exec.LookPath("rclone")

		colabEntry := map[string]any{
			"enabled":       colabEnabled,
			"cli_installed": colabErr == nil,
			"active_leases": colabActive,
			"auth_hint":     "gcloud auth application-default login && colab login",
		}
		if rrStore, ok := bridges.RemoteRunner.(*remoterun.Store); ok && rrStore != nil {
			listed := rrStore.ListColab()
			colabEntry["enrolled_accounts"] = len(listed.Accounts)
		}

		return map[string]any{
			"gcp": map[string]any{
				"enabled":       gcpEnabled,
				"cli_installed": gcloudErr == nil,
				"active_leases": gcpActive,
				"auth_hint":     "gcloud auth login && gcloud auth application-default login",
			},
			"colab": colabEntry,
			"gdrive": map[string]any{
				"enabled":       gdriveEnabled,
				"cli_installed": rcloneErr == nil,
				"auth_hint":     "rclone config",
			},
		}
	}
}
