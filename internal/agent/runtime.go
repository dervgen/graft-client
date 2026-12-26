package agent

import (
	"context"
	"crypto/ecdh"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/redact"
)

// RuntimeOptions configures shared agent runtime construction for CLI run, daemon,
// and in-process Electron TunnelManager execution.
type RuntimeOptions struct {
	Config          Config
	ConfigPath      string
	Token           string
	Version         string
	HasBwrap        bool
	Activity        *ActivityStore
	Redactor        *redact.Redactor
	Logger          *slog.Logger
	ApprovalHandler func(context.Context, protocol.CallRequest, *PermissionRule) bool
	OnPolicySync    func(protocol.PolicyDocument)
}

// Runtime holds all initialized stores, bridges, plugins, and the outbound Runner.
type Runtime struct {
	StateDir        string
	Tier            protocol.SandboxTier
	Registry        *workspace.Registry
	Bridges         RuntimeBridges
	Executor        *tools.Executor
	PluginHost      *PluginHost
	PluginLifecycle *PluginLifecycleManager
	Adapter         *ToolsExecutorAdapter
	Runner          *Runner
	SealingPriv     *ecdh.PrivateKey
	SealingPubkey   string
}

// Close shuts down plugins, executor resources, and runtime bridges in reverse order.
func (rt *Runtime) Close() {
	if rt == nil {
		return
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

	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{
		Registry:                  reg,
		Notes:                     bridges.Notes,
		Fleets:                    bridges.Fleets,
		Fleet:                     bridges.Fleet,
		Reviews:                   bridges.Reviews,
		Forker:                    bridges.Forker,
		Workdirs:                  bridges.WorkdirsBridge,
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
		Capabilities: tools.CapabilityPolicy{
			AllowMCPFork:          bridges.EffectiveCaps.AllowFork,
			AllowMCPGitHub:        allowAnyGit,
			AllowMCPGitHubRead:    ghRead,
			AllowMCPGitHubWrite:   ghWrite,
			AllowMCPInitEnv:       bridges.EffectiveCaps.AllowInitEnv,
			AllowMCPSSH:           bridges.EffectiveCaps.AllowSSH,
			AllowMCPColab:         bridges.EffectiveCaps.AllowColab,
			AllowMCPFleet:         bridges.EffectiveCaps.AllowFleet,
			AllowLegacyRunCommand: bridges.EffectiveCaps.AllowLegacyRunCommand,
		},
		Logger: logger,
	})
	if err != nil {
		bridges.Close()
		return nil, err
	}
	if bridges.Workdirs != nil {
		bridges.Workdirs.SetRunningTaskChecker(execSvc.HasRunningTask)
		bridges.Workdirs.StartAutoGC(ctx, defaultAutoGCInterval, execSvc.HasRunningTask)
	}

	pluginHost := NewPluginHost(redactor)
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
		Redactor:        redactor,
		PluginHost:      pluginHost,
		PluginLifecycle: pluginLifecycle,
		Permissions:     cfg.Permissions,
		ApprovalHandler: approvalFn,
		SandboxKind:     tier,
	}

	runnerCfg := cfg
	runnerCfg.Capabilities = bridges.EffectiveCaps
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
	pluginLifecycle.OnPluginsChanged = func(nextCfg Config) {
		runnerNext := nextCfg
		runnerNext.Capabilities = bridges.EffectiveCaps
		runner.UpdateConfigSnapshot(runnerNext)
		runner.TriggerHeartbeat()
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
		SealingPriv:     sealPriv,
		SealingPubkey:   sealPub,
	}, nil
}
