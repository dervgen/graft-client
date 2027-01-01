package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/deviceauth"
)

func cmdRun(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runAgentLoopWithContext(ctx, args, false, nil, nil); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	return nil
}

type agentLoopFlags struct {
	cfgPath        string
	logLevel       string
	sockPath       string
	listen         string
	reapOnShutdown bool
}

func newAgentLoopFlagSet(name string, enableDaemonAPI bool) (*flag.FlagSet, *agentLoopFlags) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	opts := &agentLoopFlags{}
	fs.StringVar(&opts.cfgPath, "config", agent.DefaultConfigPath(), "Path to agent.json")
	fs.StringVar(&opts.logLevel, "log-level", "", "Override log level (debug|info|warn|error)")
	fs.BoolVar(&opts.reapOnShutdown, "reap-on-shutdown", false, "Reap active temporary cloud leases on graceful daemon shutdown")
	if enableDaemonAPI {
		fs.StringVar(&opts.sockPath, "socket", "", "Override local IPC Unix socket or Windows named pipe path")
		fs.StringVar(&opts.listen, "listen", "127.0.0.1:0", "Optional loopback-only HTTP LocalAPI listen address")
	}
	return fs, opts
}

func cmdDaemon(args []string) error {
	processMode, execMode, filtered, err := agent.ParseDaemonSupervisorFlags(args)
	if err != nil {
		return &cliUsageError{err: err}
	}
	// Pre-validate daemon flags with the same FlagSet used by runAgentLoopWithContext
	// BEFORE launching the supervisor so --help exits 0 cleanly and unknown flags
	// fail fast with exit code 2 instead of triggering a 5x worker_crash_loop (LIVE-BUG-01).
	preFS, _ := newAgentLoopFlagSet("daemon", true)
	preFS.Usage = func() {
		_, _ = fmt.Fprintf(preFS.Output(), "Usage of daemon:\n")
		preFS.PrintDefaults()
		_, _ = fmt.Fprintf(preFS.Output(), "  -process-mode string\n\tDaemon process mode: supervised or single (default \"supervised\")\n")
		_, _ = fmt.Fprintf(preFS.Output(), "  -exec-worker string\n\tExec worker isolation mode: auto, on, or off (default \"auto\")\n")
	}
	if parseErr := preFS.Parse(filtered); parseErr != nil {
		if errors.Is(parseErr, flag.ErrHelp) {
			return nil
		}
		return &cliUsageError{err: parseErr}
	}
	if preFS.NArg() > 0 {
		return &cliUsageError{err: fmt.Errorf("unexpected positional arguments: %s", strings.Join(preFS.Args(), " "))}
	}
	switch processMode {
	case "single":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runAgentLoopWithContext(ctx, filtered, true, nil, nil)
	case "supervised":
		return runDaemonSupervised(filtered, execMode)
	default:
		return &cliUsageError{err: fmt.Errorf("invalid --process-mode %q (expected supervised or single)", processMode)}
	}
}

func runDaemonSupervised(args []string, execMode agent.ExecWorkerMode) error {
	cfgPath := agent.DefaultConfigPath()
	for i := 0; i < len(args); i++ {
		if v, ok := strings.CutPrefix(args[i], "--config="); ok {
			cfgPath = v
		} else if v, ok := strings.CutPrefix(args[i], "-config="); ok {
			cfgPath = v
		} else if (args[i] == "--config" || args[i] == "-config") && i+1 < len(args) {
			cfgPath = args[i+1]
			i++
		}
	}
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sup := agent.NewSupervisor(agent.SupervisorConfig{
		Executable:     exe,
		WorkerArgs:     args,
		ProcessArgs:    os.Args,
		ConfigPath:     cfgPath,
		TokenFile:      cfg.TokenFile,
		ConsoleURL:     cfg.ConsoleURL,
		StateDir:       filepath.Join(cfg.DataDir, "state"),
		Version:        version,
		Commit:         commit,
		AgentID:        cfg.AgentID,
		AutoUpdate:     cfg.AutoUpdate,
		ExecWorkerMode: execMode,
		Logger:         slog.Default(),
	})
	return sup.Run(ctx)
}

func cmdInternalWorker(args []string) error {
	if len(args) == 0 || (args[0] != "core" && args[0] != "exec") {
		return errors.New("usage: graft-agent _worker <core|exec> [daemon flags]")
	}
	// Capture raw stdout for Framed NDJSON IPC and redirect os.Stdout to os.Stderr before any init.
	ipcOut := os.Stdout
	os.Stdout = os.Stderr
	exe, _ := os.Executable()
	if args[0] == "exec" {
		return agent.RunExecWorkerLoop(os.Stdin, ipcOut, version, exe)
	}
	ipc := agent.NewIPCConn(os.Stdin, ipcOut)
	_ = ipc.Send(agent.WorkerFrame{
		Type:            "hello",
		ProtocolVersion: agent.IPCProtocolVersion,
		BinarySHA256:    agent.BinarySHA256(exe),
		WorkerVersion:   version,
		PID:             os.Getpid(),
	})
	workerCtx, workerCancel := context.WithCancel(context.Background())
	defer workerCancel()
	var bridgeMu sync.Mutex
	var bridgeDC *agent.DaemonController
	go func() {
		for {
			f, err := ipc.Recv()
			if err != nil {
				// Parent supervisor closed stdin pipe (or crashed): cancel context cleanly on all OSes.
				workerCancel()
				return
			}
			switch f.Type {
			case "ping":
				_ = ipc.Send(agent.WorkerFrame{Type: "pong", Seq: f.Seq})
			case "shutdown":
				workerCancel()
				return
			case "update_status":
				if f.UpdateStatus != nil {
					bridgeMu.Lock()
					dc := bridgeDC
					bridgeMu.Unlock()
					if dc != nil {
						dc.SetUpdateStatus(*f.UpdateStatus)
					}
				}
			case "drain_abort":
				bridgeMu.Lock()
				dc := bridgeDC
				bridgeMu.Unlock()
				if dc != nil {
					if r := dc.Runner(); r != nil {
						r.AbortDrain()
					}
				}
			case "drain_req":
				seq, deadlineMS := f.Seq, f.DeadlineMS
				go func() {
					bridgeMu.Lock()
					dc := bridgeDC
					bridgeMu.Unlock()
					if dc == nil || dc.Runner() == nil {
						_ = ipc.Send(agent.WorkerFrame{Type: "drain_ack", Seq: seq, OK: true})
						workerCancel()
						return
					}
					var deadline time.Time
					if deadlineMS > 0 {
						deadline = time.UnixMilli(deadlineMS)
					}
					active, tasks, ok := dc.Runner().WaitIdleAndDrain(workerCtx, deadline)
					_ = ipc.Send(agent.WorkerFrame{
						Type:         "drain_ack",
						Seq:          seq,
						OK:           ok,
						ActiveCalls:  active,
						RunningTasks: tasks,
					})
					if ok {
						workerCancel()
					}
				}()
			}
		}
	}()
	onDCReady := func(dc *agent.DaemonController) {
		bridgeMu.Lock()
		bridgeDC = dc
		bridgeMu.Unlock()
	}
	err := runAgentLoopWithContext(workerCtx, args[1:], true, ipc, onDCReady)
	if err != nil {
		switch {
		case deviceauth.IsFatalAuthError(err):
			workerCancel()
			os.Exit(agent.ExitCodeAuthFatal) //nolint:gocritic // workerCancel explicitly invoked before os.Exit
		case errors.Is(err, agent.ErrNotPaired), errors.Is(err, flag.ErrHelp):
			workerCancel()
			os.Exit(agent.ExitCodeConfigInvalid)
		}
		errLow := strings.ToLower(err.Error())
		if strings.Contains(errLow, "flag provided but not defined") ||
			strings.Contains(errLow, "flag needs an argument") ||
			strings.Contains(errLow, "invalid boolean value") ||
			errors.Is(err, agent.ErrConfigInvalid) {
			workerCancel()
			os.Exit(agent.ExitCodeConfigInvalid)
		}
		return err
	}
	return nil
}

func cmdWorker(args []string) error {
	if len(args) < 2 || args[0] != "restart" || args[1] != "core" {
		return errors.New("usage: graft-agent worker restart core")
	}
	fs := flag.NewFlagSet("worker restart core", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	info, err := agent.ReadDaemonRuntimeInfo(filepath.Join(cfg.DataDir, "state"))
	if err != nil {
		return fmt.Errorf("daemon not running (%w); start with `graft-agent daemon`", err)
	}
	var (
		client   *http.Client
		endpoint string
		authHdr  string
	)
	if info.Addr != "" && info.Token != "" {
		client = &http.Client{Timeout: 5 * time.Second}
		endpoint = "http://" + info.Addr + "/local/v1/worker/restart"
		authHdr = "Bearer " + info.Token
	} else if info.Socket != "" {
		dialer := &net.Dialer{Timeout: 3 * time.Second}
		client = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, "unix", info.Socket)
				},
			},
		}
		endpoint = "http://localhost/local/v1/worker/restart"
	} else {
		return fmt.Errorf("daemon pid=%d has no reachable LocalAPI endpoint", info.PID)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, nil)
	if err != nil {
		return err
	}
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to request worker restart from daemon pid=%d: %w", info.PID, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("worker restart rejected by daemon pid=%d (HTTP %d)", info.PID, resp.StatusCode)
	}
	fmt.Printf("Requested core worker restart on daemon pid=%d\n", info.PID)
	return nil
}

type daemonShutdownResources struct {
	closeRuntime   func()
	closeIncidents func() error
	closeActivity  func() error
}

// closeDaemonResources executes the deterministic teardown sequence:
// rt.Close() finishes draining in-flight tasks/reapers while incStore and act remain open,
// then incStore.Close() closes the incident store, and finally act.Close() closes the shared SQLite DB.
func closeDaemonResources(res daemonShutdownResources) error {
	if res.closeRuntime != nil {
		res.closeRuntime()
	}
	var firstErr error
	if res.closeIncidents != nil {
		firstErr = res.closeIncidents()
	}
	if res.closeActivity != nil {
		if err := res.closeActivity(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func runAgentLoopWithContext(parentCtx context.Context, args []string, enableDaemonAPI bool, workerIPC *agent.IPCConn, onDCReady func(*agent.DaemonController)) error {
	name := "run"
	if enableDaemonAPI {
		name = "daemon"
	}
	fs, opts := newAgentLoopFlagSet(name, enableDaemonAPI)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgPath := &opts.cfgPath
	logLevel := &opts.logLevel
	reapOnShutdown := &opts.reapOnShutdown
	sockPath := opts.sockPath
	listen := opts.listen
	if abs, aErr := filepath.Abs(*cfgPath); aErr == nil {
		*cfgPath = abs
	}
	if strings.TrimSpace(sockPath) != "" {
		if abs, aErr := filepath.Abs(sockPath); aErr == nil {
			sockPath = abs
		}
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.DataDir) != "" {
		if abs, aErr := filepath.Abs(cfg.DataDir); aErr == nil {
			cfg.DataDir = abs
		}
	}
	if strings.TrimSpace(cfg.TokenFile) != "" {
		if abs, aErr := filepath.Abs(cfg.TokenFile); aErr == nil {
			cfg.TokenFile = abs
		}
	}
	if strings.TrimSpace(*logLevel) != "" {
		cfg.Logging.Level = strings.ToLower(strings.TrimSpace(*logLevel))
	}
	if err := agent.ValidateConfig(cfg); err != nil {
		return fmt.Errorf("invalid agent config: %w", err)
	}
	tok, err := agent.LoadToken(cfg.TokenFile)
	if err != nil {
		return fmt.Errorf("agent not paired (run `graft-agent login --console <url>`): %w", err)
	}
	if _, err := workspace.ParseMode(cfg.MaxMode); err != nil {
		return err
	}
	hasBwrap := hasBinary("bwrap")

	stateDir := filepath.Join(cfg.DataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	stateLock, err := atomicfile.AcquireDirLock(filepath.Join(stateDir, "agent.lock"))
	if err != nil {
		return fmt.Errorf("another graft-agent instance holds %s: %w", stateDir, err)
	}
	defer func() { _ = stateLock.Close() }()
	act, redactor, err := openDaemonActivity(cfg, tok)
	if err != nil {
		return err
	}
	var (
		rt          *agent.Runtime
		incStore    *agent.IncidentStore
		incDegraded bool
	)
	defer func() {
		_ = closeDaemonResources(daemonShutdownResources{
			closeRuntime: func() {
				if rt != nil {
					rt.Close()
				}
			},
			closeIncidents: func() error {
				if incStore != nil {
					return incStore.Close()
				}
				return nil
			},
			closeActivity: act.Close,
		})
	}()
	logger := slog.New(act.NewLogHandler(os.Stdout))

	// Anchor long-lived daemon (or any run with a deleted inherited cwd) to data_dir
	// so subprocesses (git, rg, bwrap, ssh, plugins) never fail with getcwd() errors
	// after the launcher deletes a temporary directory.
	_, wdErr := os.Getwd()
	if (enableDaemonAPI || wdErr != nil) && cfg.DataDir != "" {
		if chErr := os.Chdir(cfg.DataDir); chErr != nil {
			logger.Warn("failed to switch working directory to data_dir", "dir", cfg.DataDir, "error", chErr)
		} else if wdErr != nil {
			logger.Warn("inherited working directory is unavailable; switched to data_dir", "dir", cfg.DataDir, "error", wdErr)
		}
	}

	ctx, stop := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	go act.RunPeriodicPrune(ctx, time.Hour)

	// Initialize IncidentStore before BuildRuntime; teardown runs rt.Close() -> incStore.Close() -> act.Close().
	if sharedDB := act.DB(); sharedDB != nil {
		incStore = agent.NewIncidentStoreWithDB(sharedDB, stateDir, nil)
	} else {
		incStore, incDegraded, _ = agent.OpenIncidentStore(stateDir, agent.DefaultLogsDir(cfg), nil)
	}
	if act.WasDBQuarantined() {
		incDegraded = true
		if incStore != nil {
			_ = incStore.Record(protocol.AgentIncident{
				Source:      "client",
				Kind:        "audit_db_corrupt",
				Severity:    "error",
				Domain:      toolspec.DomainLocalEnv,
				ErrorClass:  toolspec.ErrClassUnknown,
				SummaryCode: "sqlite_quarantined_recreated",
			})
		}
	}
	if incStore != nil {
		incStore.SetRedactor(redactor)
	}

	rt, err = agent.BuildRuntime(ctx, agent.RuntimeOptions{
		Config:         cfg,
		ConfigPath:     *cfgPath,
		Token:          tok,
		Version:        version,
		HasBwrap:       hasBwrap,
		ReapOnShutdown: *reapOnShutdown,
		Activity:       act,
		Redactor:       redactor,
		Logger:         logger,
	})
	if err != nil {
		return err
	}
	tier := rt.Tier
	adapter := rt.Adapter
	runner := rt.Runner
	if incStore != nil {
		adapter.SetIncidentStore(incStore)
		incStore.ReconcileLostTasks(adapter.RunningTaskIDs())
	}
	attachIncidents := func(r *agent.Runner) {
		if r == nil || incStore == nil {
			return
		}
		if incDegraded {
			r.Dependencies().Set(toolspec.DomainLocalEnv+":audit_db", protocol.DependencyHealth{
				Status:     "degraded",
				ErrorClass: toolspec.ErrClassUnknown,
			})
		}
		r.SetIncidentStore(incStore)
		r.SetCrashHandler(func(comp, fp string, _ any) {
			_ = incStore.Record(protocol.AgentIncident{
				Source:      "client",
				Kind:        "crash",
				Severity:    "error",
				Domain:      toolspec.DomainWorker,
				ErrorClass:  toolspec.ErrClassInternalPanic,
				SummaryCode: "panic_recovered",
				Detail:      map[string]any{"component": comp, "fingerprint": fp},
			})
		})
	}
	attachIncidents(runner)
	defer func() {
		_ = act.RecordOperation(agent.OperationRecord{
			Event:       "agent_stop",
			AgentID:     cfg.AgentID,
			SandboxTier: string(tier),
			Status:      "ok",
		})
	}()

	if enableDaemonAPI {
		dc := agent.NewDaemonController(*cfgPath, cfg, runner, logger)
		adapter.ApprovalHandler = dc.RequestApproval
		var localAPI *agent.LocalAPIServer
		applyHotReload := func(next agent.Config) {
			adapter.SetPermissions(next.Permissions)
			adapter.SetMCPScopes(next.Capabilities.EffectiveMCPScopePolicy())
			effCaps := agent.EffectiveCapabilities(next.Capabilities.AgentCapabilities, rt.Bridges.Wired)
			if parsedMode, mErr := workspace.ParseMode(next.MaxMode); mErr == nil {
				effProfiles := next.CommandProfiles
				if next.CommandProfiles == nil {
					effProfiles = tools.DefaultEnabledProfileIDs()
				}
				effAllowed := next.AllowedCommands
				if next.AllowedCommands == nil {
					effAllowed = tools.ResolveProfileCommands(effProfiles, next.CustomCommands)
				}
				var ghRead, ghWrite *bool
				allowAnyGit := effCaps.AllowGitHub || effCaps.AllowGitLab
				if allowAnyGit {
					r := (effCaps.AllowGitHub && effCaps.AllowGitHubRead) || (effCaps.AllowGitLab && effCaps.AllowGitLabRead)
					w := (effCaps.AllowGitHub && effCaps.AllowGitHubWrite) || (effCaps.AllowGitLab && effCaps.AllowGitLabWrite)
					ghRead, ghWrite = &r, &w
				}
				capPol := toolspec.CapabilityPolicy{
					AllowMCPFork:        effCaps.AllowFork,
					AllowMCPGitHub:      allowAnyGit,
					AllowMCPGitHubRead:  ghRead,
					AllowMCPGitHubWrite: ghWrite,
					AllowMCPInitEnv:     effCaps.AllowInitEnv,
					AllowMCPSSH:         effCaps.AllowSSH,
					AllowMCPColab:       effCaps.AllowColab,
					AllowMCPFleet:       effCaps.AllowFleet,
				}
				rt.Executor.ApplyRuntimeLimits(
					parsedMode,
					int64(next.Resources.MaxMemoryMB)*1024*1024,
					int64(next.Resources.MaxDiskGB)*1024*1024*1024,
					int64(next.Resources.TmpfsMB)*1024*1024,
					next.Resources.CommandTimeoutSeconds,
					&capPol,
					effAllowed,
					effProfiles,
					next.CustomCommands,
				)
				rt.Executor.SetConcurrency(next.MaxExecConcurrency)
			}
			rt.Bridges.ApplyResourceLimits(next.Resources)
			if rt.PluginLifecycle != nil {
				rt.PluginLifecycle.ReconcilePlugins(ctx, next)
			}
			if live := dc.Runner(); live != nil {
				runnerNext := next
				runnerNext.Capabilities.AgentCapabilities = effCaps
				live.UpdateConfigSnapshot(runnerNext)
				live.SetCallConcurrency(next.EffectiveMaxCallConcurrency())
				live.SetRemoteViewEnabled(next.RemoteViewEnabled())
				live.TriggerHeartbeat()
			}
			act.UpdateLoggingConfig(next.Logging)
			if workerIPC != nil {
				effAuto := next.EffectiveAutoUpdate()
				effAuto.Mode = agent.ResolveAutoUpdateMode(next, effAuto.Mode)
				_ = workerIPC.Send(agent.WorkerFrame{Type: "update_config", UpdateConfig: &effAuto})
			}
			logger.Info("hot-reloaded safe config fields",
				"permissions", len(next.Permissions),
				"max_mode", next.MaxMode,
				"max_exec_concurrency", next.MaxExecConcurrency,
				"max_call_concurrency", next.EffectiveMaxCallConcurrency(),
				"max_memory_mb", next.Resources.MaxMemoryMB,
				"tmpfs_mb", next.Resources.TmpfsMB,
				"max_disk_gb", next.Resources.MaxDiskGB,
				"max_workspaces", next.Resources.EffectiveMaxWorkspaces(),
				"max_workdirs", next.Resources.EffectiveMaxWorkdirs(),
				"allow_remote_view", next.RemoteViewEnabled(),
			)
		}
		dc.SetReloadHandler(applyHotReload)
		if rt.Bridges.SandboxManager != nil {
			rt.Bridges.SandboxManager.SetApplyLimitsHandler(func(nextRes agent.ResourceConfig) (agent.ResourceConfig, error) {
				var updatedCfg agent.Config
				var saveErr error
				updateFn := func() {
					curCfg, lErr := agent.LoadConfig(*cfgPath)
					if lErr != nil {
						saveErr = lErr
						return
					}
					curCfg.Resources.MaxWorkspaces = nextRes.MaxWorkspaces
					curCfg.Resources.MaxWorkdirs = nextRes.MaxWorkdirs
					curCfg.Resources.WorkspaceTTLHours = nextRes.WorkspaceTTLHours
					curCfg.Resources.WorkspaceIdleTTLHours = nextRes.WorkspaceIdleTTLHours
					curCfg.Resources.AutoGCIntervalMinutes = nextRes.AutoGCIntervalMinutes
					curCfg.Resources.AutoCleanupMergedPR = nextRes.AutoCleanupMergedPR
					if vErr := agent.ValidateConfig(curCfg); vErr != nil {
						saveErr = vErr
						return
					}
					if sErr := agent.SaveConfig(*cfgPath, curCfg); sErr != nil {
						saveErr = sErr
						return
					}
					updatedCfg = curCfg
				}
				if localAPI != nil {
					localAPI.WithConfigLock(updateFn)
				} else {
					updateFn()
				}
				if saveErr != nil {
					return agent.ResourceConfig{}, saveErr
				}
				dc.UpdateConfig(updatedCfg)
				applyHotReload(updatedCfg)
				return updatedCfg.Resources, nil
			})
		}
		policySyncFn := func(doc protocol.PolicyDocument) {
			logger.Info("applied synced policy revision", "revision", doc.Revision, "default_mode", doc.DefaultMode, "rules", len(doc.CommandRules))
			dc.Publish("policy_updated", doc)
		}
		configSyncFn := func(_ context.Context, ev protocol.ConfigSyncEvent) protocol.ConfigAckRequest {
			var nextCfg agent.Config
			var ack protocol.ConfigAckRequest
			runSync := func() {
				curCfg, lErr := agent.LoadConfig(*cfgPath)
				if lErr != nil {
					ack = protocol.ConfigAckRequest{Revision: ev.Revision, Status: "rejected", Error: lErr.Error()}
					return
				}
				var appliedRev int64
				if live := dc.Runner(); live != nil {
					appliedRev = live.AppliedConfigRevision()
				}
				nextCfg, ack = agent.ApplyRemoteConfigSync(*cfgPath, curCfg, appliedRev, ev, hasBwrap)
			}
			if localAPI != nil {
				localAPI.WithConfigLock(runSync)
			} else {
				runSync()
			}
			if ack.Status == "applied" || ack.Status == "pending_restart" {
				applyHotReload(nextCfg)
				dc.UpdateConfig(nextCfg)
				dc.Publish("config_reloaded", map[string]any{"revision": ev.Revision, "status": ack.Status})
			}
			return ack
		}
		secretPushFn := func(pCtx context.Context, ev protocol.SecretSealedPushEvent) {
			curCfg, lErr := agent.LoadConfig(*cfgPath)
			if lErr != nil {
				logger.Warn("failed to load config for sealed secret push", "ticket_id", ev.TicketID, "error", lErr)
				return
			}
			rrStore, _ := rt.Bridges.RemoteRunner.(*remoterun.Store)
			var replay *agent.TicketReplayGuard
			if live := dc.Runner(); live != nil {
				replay = live.TicketReplayGuard()
			}
			if sErr := agent.ApplySealedSecret(pCtx, ev, curCfg, rt.SealingPriv, rt.Bridges.GitHosts, rrStore, replay); sErr != nil {
				logger.Warn("failed to apply sealed secret push", "ticket_id", ev.TicketID, "target_kind", ev.TargetKind, "error", sErr)
				return
			}
			logger.Info("applied E2E sealed secret", "ticket_id", ev.TicketID, "target_kind", ev.TargetKind)
			dc.Publish("secret_applied", map[string]any{"ticket_id": ev.TicketID, "target_kind": ev.TargetKind})
		}
		controlActionFn := func(_ context.Context, ev protocol.ControlActionEvent) {
			curCfg, lErr := agent.LoadConfig(*cfgPath)
			if lErr != nil || !curCfg.Capabilities.AllowRemoteConfig {
				logger.Warn("ignoring remote control action while allow_remote_config=false", "action", ev.Action)
				return
			}
			switch strings.ToLower(strings.TrimSpace(ev.Action)) {
			case "pause":
				dc.Pause()
			case "resume":
				dc.Resume()
			case "reload":
				if _, rErr := dc.Reload(); rErr != nil {
					logger.Warn("remote control reload failed", "error", rErr)
				}
			default:
				logger.Warn("ignoring unsupported remote control action", "action", ev.Action)
			}
		}
		if workerIPC != nil {
			dc.SetServerCapsForwarder(func(caps map[string]any) {
				_ = workerIPC.Send(agent.WorkerFrame{
					Type:       "server_caps",
					ServerCaps: caps,
				})
			})
		}
		wireRunner := func(r *agent.Runner) {
			if r != nil {
				rt.Bridges.SetDependencyTracker(r.Dependencies())
				if rt.Bridges.SandboxManager != nil {
					r.SetGraftStorageUsageProvider(rt.Bridges.SandboxManager.StorageUsageSnapshot)
				}
				attachIncidents(r)
				r.SetServerCapsHandler(dc.HandleServerCaps)
				if workerIPC != nil {
					r.SetUpdateHintHandler(func(minVer, recVer string) {
						_ = workerIPC.Send(agent.WorkerFrame{
							Type:                    "update_hint",
							MinAgentVersion:         minVer,
							RecommendedAgentVersion: recVer,
						})
					})
				}
			}
			r.SetOnStateChange(func() {
				if dc.Runner() == r {
					dc.Publish("status", dc.Snapshot())
				}
			})
			r.SetPolicySyncHandler(policySyncFn)
			r.SetRemoteConfigSupport(rt.SealingPubkey, hasBwrap, rt.Bridges.GitHosts, configSyncFn, secretPushFn, controlActionFn)
		}
		wireRunner(runner)

		var (
			runMu     sync.Mutex
			runCancel context.CancelFunc
			runDone   chan struct{}
			runGen    uint64
		)
		startSupervisedRunner := func(r *agent.Runner) {
			rCtx, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			runMu.Lock()
			prevCancel := runCancel
			runGen++
			gen := runGen
			runCancel = cancel
			runDone = done
			runMu.Unlock()
			if prevCancel != nil {
				prevCancel()
			}
			go func() {
				defer func() {
					cancel()
					runMu.Lock()
					if runGen == gen {
						runCancel = nil
						runDone = nil
					}
					runMu.Unlock()
					close(done)
				}()
				runErr := r.Run(rCtx)
				if errors.Is(runErr, context.Canceled) || ctx.Err() != nil {
					return
				}
				if runErr != nil {
					runMu.Lock()
					stale := runGen != gen
					runMu.Unlock()
					if stale {
						return
					}
					dc.SetLastError(runErr.Error())
					if deviceauth.IsFatalAuthError(runErr) {
						logger.Error("daemon tunnel stopped due to fatal auth/quota error; keeping LocalAPI open for re-pairing", "error", runErr)
					} else {
						logger.Error("daemon tunnel exited unexpectedly; keeping LocalAPI open", "error", runErr)
					}
					dc.Publish("status", dc.Snapshot())
				}
			}()
		}
		stopSupervisedRunnerWait := func() bool {
			runMu.Lock()
			runGen++
			cancel := runCancel
			done := runDone
			runMu.Unlock()
			if cancel != nil {
				cancel()
			}
			if done != nil {
				select {
				case <-done:
					return true
				case <-time.After(5 * time.Second):
					return false
				}
			}
			return true
		}
		stopSupervisedRunner := func() {
			_ = stopSupervisedRunnerWait()
		}
		restartSupervisedRunner := func() error {
			nextCfg, lErr := agent.LoadConfig(*cfgPath)
			if lErr != nil {
				return lErr
			}
			if vErr := agent.ValidateConfig(nextCfg); vErr != nil {
				return vErr
			}
			nextTok, tErr := agent.LoadToken(nextCfg.TokenFile)
			if tErr != nil {
				return fmt.Errorf("%w: %w", agent.ErrNotPaired, tErr)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if agent.IsLoopbackURL(nextCfg.ConsoleURL) != agent.IsLoopbackURL(cfg.ConsoleURL) {
				return errors.New("switching between loopback HTTP and remote HTTPS console URL requires restarting `graft-agent daemon`")
			}
			if nextCfg.MaxMode != dc.CurrentConfig().MaxMode {
				return errors.New("changing max_mode across re-pairing requires restarting `graft-agent daemon`")
			}
			if redactor != nil {
				redactor.RegisterSecret(nextTok)
			}
			if !stopSupervisedRunnerWait() {
				return errors.New("previous daemon tunnel is still shutting down; retry shortly")
			}
			adapter.SetPermissions(nextCfg.Permissions)
			adapter.SetMCPScopes(nextCfg.Capabilities.EffectiveMCPScopePolicy())
			nextRunnerCfg := nextCfg
			nextRunnerCfg.Capabilities.AgentCapabilities = agent.EffectiveCapabilities(nextCfg.Capabilities.AgentCapabilities, rt.Bridges.Wired)
			nextRunner, nErr := agent.NewRunner(nextRunnerCfg, nextTok, version, adapter, logger)
			if nErr != nil {
				dc.SetRunner(nil)
				return nErr
			}
			nextRunner.SetActivityStore(act)
			nextRunner.SetPluginHost(rt.PluginHost)
			nextRunner.SetPolicyPath(filepath.Join(stateDir, "policy.json"))
			nextRunner.SetRemoteConfigStateDir(stateDir)
			wireRunner(nextRunner)
			dc.UpdateConfig(nextCfg)
			dc.SetRunner(nextRunner)
			startSupervisedRunner(nextRunner)
			dc.Publish("status", dc.Snapshot())
			return nil
		}
		dc.SetTunnelControl(stopSupervisedRunner, restartSupervisedRunner)

		gitStore := rt.Bridges.GitHosts
		if gitStore == nil {
			var gErr error
			gitStore, gErr = agent.NewGitHostStore(stateDir)
			if gErr != nil {
				return gErr
			}
		}
		var tokBuf [24]byte
		if _, rErr := rand.Read(tokBuf[:]); rErr != nil {
			return rErr
		}
		apiToken := hex.EncodeToString(tokBuf[:])
		var aErr error
		localAPI, aErr = agent.NewLocalAPIServer(*cfgPath, apiToken, version, hasBwrap, gitStore)
		if aErr != nil {
			return aErr
		}
		if workerIPC != nil {
			localAPI.SetWorkerRestartByRoleHandler(func(role string) error {
				return workerIPC.Send(agent.WorkerFrame{Type: "restart_req", Role: role})
			})
			dc.SetUpdateControl(
				func() error { return workerIPC.Send(agent.WorkerFrame{Type: "update_check_req"}) },
				func() error { return workerIPC.Send(agent.WorkerFrame{Type: "update_apply_req"}) },
			)
		}
		localAPI.SetActivityStore(act)
		localAPI.SetIncidentStore(incStore)
		localAPI.SetDaemonController(dc)
		localAPI.SetWorkdirRuntime(rt.Bridges.Sandbox, rt.Bridges.Workdirs, rt.Bridges.StorageCaps)
		localAPI.SetSandboxRuntime(rt.Bridges.SandboxManager)
		localAPI.SetShutdownHandler(stop)
		if rt.PluginLifecycle != nil {
			rt.PluginLifecycle.WithConfigLock = localAPI.WithConfigLock
			rt.PluginLifecycle.OnPluginsChanged = func(nextCfg agent.Config) {
				dc.UpdateConfig(nextCfg)
				if live := dc.Runner(); live != nil {
					runnerNext := nextCfg
					runnerNext.Capabilities.AgentCapabilities = agent.EffectiveCapabilities(nextCfg.Capabilities.AgentCapabilities, rt.Bridges.Wired)
					live.UpdateConfigSnapshot(runnerNext)
					live.TriggerHeartbeat()
				}
				dc.Publish("plugins_updated", map[string]any{"count": len(nextCfg.Plugins)})
			}
		}
		absCfgPath, absErr := filepath.Abs(*cfgPath)
		if absErr != nil {
			absCfgPath = *cfgPath
		}
		svcMgr := &agent.ServiceManager{UID: os.Getuid()}
		defaultSvcCfg := agent.ServiceConfig{
			ConfigPath: absCfgPath,
			LogsDir:    agent.DefaultLogsDir(cfg),
		}
		localAPI.SetServiceControl(svcMgr, defaultSvcCfg)
		if cfg.AutoStart {
			svcCtx, svcCancel := context.WithTimeout(ctx, 15*time.Second)
			if _, svcErr := agent.ReconcileAutoStart(svcCtx, svcMgr, defaultSvcCfg, true); svcErr != nil {
				logger.Warn("auto_start reconciliation failed", "error", svcErr)
			}
			svcCancel()
		}
		// Initialize persisted auto-update state immediately so /status and HealthAutoUpdateFailed
		// reflect prior rollbacks/errors without waiting for a fresh supervisor IPC frame.
		if updSt, uErr := agent.LoadUpdateState(stateDir); uErr == nil {
			effAuto := cfg.EffectiveAutoUpdate()
			effAuto.Mode = agent.ResolveAutoUpdateMode(cfg, effAuto.Mode)
			dc.SetUpdateStatus(updSt.Snapshot(effAuto, version))
		}
		if onDCReady != nil {
			onDCReady(dc)
		}

		if strings.TrimSpace(sockPath) == "" {
			sockPath = agent.DefaultLocalSocketPath(cfg)
		}
		ipcInfo := agent.DaemonRuntimeInfo{PID: os.Getpid(), Token: apiToken}
		var closers []func()
		defer func() {
			stopSupervisedRunner()
			for i := len(closers) - 1; i >= 0; i-- {
				closers[i]()
			}
			agent.RemoveDaemonRuntimeInfo(stateDir)
		}()

		if ipcLn, lErr := agent.ListenLocalSocket(sockPath); lErr == nil {
			ipcInfo.Socket = sockPath
			ipcSrv := &http.Server{Handler: localAPI.TrustedSocketHandler(), ReadHeaderTimeout: 0, WriteTimeout: 0}
			go func() { _ = ipcSrv.Serve(ipcLn) }()
			closers = append(closers, func() {
				shutCtx, c := context.WithTimeout(context.Background(), 3*time.Second)
				defer c()
				_ = ipcSrv.Shutdown(shutCtx)
				_ = ipcLn.Close()
				if runtime.GOOS != "windows" {
					_ = os.Remove(sockPath)
				}
			})
		} else {
			logger.Warn("failed to bind local IPC socket; falling back to loopback HTTP", "socket", sockPath, "error", lErr)
		}

		if strings.TrimSpace(listen) != "" {
			if !agent.IsLoopbackBind(listen) {
				return fmt.Errorf("refusing non-loopback bind %q for daemon LocalAPI", listen)
			}
			httpLn, hErr := net.Listen("tcp", listen)
			if hErr != nil {
				return hErr
			}
			ipcInfo.Addr = httpLn.Addr().String()
			httpSrv := &http.Server{Handler: localAPI.Handler(), ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 0, IdleTimeout: 60 * time.Second}
			go func() { _ = httpSrv.Serve(httpLn) }()
			closers = append(closers, func() {
				shutCtx, c := context.WithTimeout(context.Background(), 3*time.Second)
				defer c()
				_ = httpSrv.Shutdown(shutCtx)
			})
		}
		if wErr := agent.WriteDaemonRuntimeInfo(stateDir, ipcInfo); wErr != nil {
			return wErr
		}
		logger.Info("daemon LocalAPI ready", "socket", ipcInfo.Socket, "addr", ipcInfo.Addr)
		_ = act.RecordOperation(agent.OperationRecord{
			Event:       "agent_start",
			AgentID:     cfg.AgentID,
			SandboxTier: string(tier),
			Action:      cfg.ConsoleURL,
			Status:      "ok",
		})
		logger.Info("starting graft-agent",
			"name", cfg.AgentName,
			"agent_id", cfg.AgentID,
			"os", runtime.GOOS,
			"arch", runtime.GOARCH,
			"sandbox_tier", string(tier),
			"logs_dir", act.Dir(),
		)
		startSupervisedRunner(runner)
		<-ctx.Done()
		return nil
	}
	_ = act.RecordOperation(agent.OperationRecord{
		Event:       "agent_start",
		AgentID:     cfg.AgentID,
		SandboxTier: string(tier),
		Action:      cfg.ConsoleURL,
		Status:      "ok",
	})

	logger.Info("starting graft-agent",
		"name", cfg.AgentName,
		"agent_id", cfg.AgentID,
		"os", runtime.GOOS,
		"arch", runtime.GOARCH,
		"sandbox_tier", string(tier),
		"logs_dir", act.Dir(),
	)
	err = runner.Run(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	if deviceauth.IsFatalAuthError(err) {
		return fmt.Errorf("%w (re-run `graft-agent login --console %s`)", err, cfg.ConsoleURL)
	}
	return err
}
