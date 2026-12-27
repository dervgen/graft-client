// Command graft-agent runs the cross-platform outbound local executor for the
// three-tier graft architecture (RFC-0011). It pairs with graft-console via
// RFC 8628-style Device Code auth, holds all local workspaces, credentials,
// operation history, and structured logs, and runs completely standalone in
// CLI-only mode (with an optional Electron desktop configuration UI).
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/nodelabels"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/deviceauth"
	"github.com/dervgen/solum/core/redact"
)

var (
	version = "1.13.1-dev"
	commit  = "dev"
)

func parseWaitPIDFlag(rawArgs []string) (pid int, rest []string) {
	rest = make([]string, 0, len(rawArgs))
	for i := 0; i < len(rawArgs); i++ {
		a := rawArgs[i]
		if v, ok := strings.CutPrefix(a, "--wait-pid="); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				pid = n
			}
			continue
		}
		if v, ok := strings.CutPrefix(a, "-wait-pid="); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				pid = n
			}
			continue
		}
		if (a == "--wait-pid" || a == "-wait-pid") && i+1 < len(rawArgs) {
			if n, err := strconv.Atoi(strings.TrimSpace(rawArgs[i+1])); err == nil && n > 0 {
				pid = n
			}
			i++
			continue
		}
		rest = append(rest, a)
	}
	return pid, rest
}

func extractConfigFlag(args []string) string {
	for i := 0; i < len(args); i++ {
		if v, ok := strings.CutPrefix(args[i], "--config="); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(args[i], "-config="); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		if (args[i] == "--config" || args[i] == "-config") && i+1 < len(args) && strings.TrimSpace(args[i+1]) != "" {
			return strings.TrimSpace(args[i+1])
		}
	}
	return agent.DefaultConfigPath()
}

func main() {
	waitPID, argsAll := parseWaitPIDFlag(os.Args[1:])
	if waitPID > 0 {
		agent.WaitForParentPID(waitPID, 15*time.Second)
	}
	if len(argsAll) < 1 {
		printUsage()
		os.Exit(2)
	}
	sub := argsAll[0]
	args := argsAll[1:]
	if sub == "_prewarm-netbridge" {
		os.Exit(runPrewarmNetBridge(args))
	}
	if sub != "version" && sub != "--version" && sub != "_worker" && sub != "update" && sub != "plugin-serve" {
		if exe, eErr := os.Executable(); eErr == nil {
			// Only remove "<exe>.old" after loading config successfully so a broken config
			// after an upgrade never destroys the rollback backup before manual `--rollback`.
			if cfg, lErr := agent.LoadConfig(extractConfigFlag(args)); lErr == nil && strings.TrimSpace(cfg.DataDir) != "" {
				agent.CleanupOldBinaryIfSafe(exe, filepath.Join(cfg.DataDir, "state"))
			}
		}
	}
	var err error
	switch sub {
	case "login", "pair":
		err = cmdLogin(args)
	case "auth":
		err = cmdAuth(args)
	case "logout":
		err = cmdLogout(args)
	case "run":
		err = cmdRun(args)
	case "daemon":
		err = cmdDaemon(args)
	case "service":
		err = cmdService(args)
	case "status":
		err = cmdStatus(args)
	case "doctor":
		err = cmdDoctor(args)
	case "netcheck":
		err = cmdNetcheck(args)
	case "bugreport":
		err = cmdBugreport(args)
	case "update":
		err = cmdUpdate(args)
	case "config":
		err = cmdConfig(args)
	case "action":
		err = cmdAction(args)
	case "proposals":
		err = cmdProposals(args)
	case "history":
		err = cmdHistory(args)
	case "logs":
		err = cmdLogs(args)
	case "incidents":
		err = cmdIncidents(args)
	case "worker":
		err = cmdWorker(args)
	case "_worker":
		err = cmdInternalWorker(args)
	case "plugin":
		err = cmdPlugin(args)
	case "plugin-serve":
		err = cmdPluginServe(args)
	case "workdir":
		err = cmdWorkdir(args)
	case "sandbox":
		err = cmdSandbox(args)
	case "storage":
		err = cmdStorage(args)
	case "ui":
		err = cmdUI(args)
	case "ui-api":
		err = cmdUIAPI(args)
	case "version", "--version":
		fmt.Printf("graft-agent %s (%s) %s/%s\n", version, commit, runtime.GOOS, runtime.GOARCH)
	default:
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "graft-agent %s failed: %v\n", sub, err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: graft-agent <login|auth|logout|run|daemon|service|status|doctor|netcheck|bugreport|update|config|action|proposals|history|logs|plugin|workdir|sandbox|storage|ui|ui-api|version> [flags]")
	fmt.Fprintln(os.Stderr, "CLI-only mode works standalone without Electron. Run `graft-agent ui` to launch the optional desktop UI.")
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func openActivity(cfg agent.Config, extraSecrets ...string) (*agent.ActivityStore, *redact.Redactor, error) {
	red := redact.NewRedactor()
	for _, s := range extraSecrets {
		if strings.TrimSpace(s) != "" {
			red.RegisterSecret(s)
		}
	}
	st, err := agent.NewActivityStore(agent.DefaultLogsDir(cfg), cfg.Logging, red)
	if err != nil {
		return nil, red, err
	}
	return st, red, nil
}

func detectDesktopDir() (desktopDir string, built bool) {
	candidates := []string{}
	if env := strings.TrimSpace(os.Getenv("GRAFT_AGENT_DESKTOP_DIR")); env != "" {
		candidates = append(candidates, env)
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "desktop"),
			filepath.Join(exeDir, "..", "desktop"),
		)
	}
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(wd, "desktop"))
	}
	for _, dir := range candidates {
		pkg := filepath.Join(dir, "package.json")
		if _, err := os.Stat(pkg); err == nil { //nolint:gosec // probing local desktop bundle candidates
			_, mainErr := os.Stat(filepath.Join(dir, "dist-electron", "main.js")) //nolint:gosec // probing local desktop bundle
			_, htmlErr := os.Stat(filepath.Join(dir, "dist", "index.html"))       //nolint:gosec // probing local desktop bundle
			return dir, mainErr == nil && htmlErr == nil
		}
	}
	return "", false
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	consoleURL := fs.String("console", "", "graft-console HTTPS base URL")
	name := fs.String("name", "", "Display label for this machine")
	maxMode := fs.String("max-mode", "", "Local permission ceiling (read|write|exec)")
	allowUnsandboxed := fs.Bool("allow-unsandboxed-exec", false, "Explicitly permit unsandboxed exec (escalates to Tier C approval)")
	authKeyFile := fs.String("auth-key-file", "", "Path to file containing a gkey1_* pre-auth key for headless onboarding")
	tokenStdin := fs.Bool("token-stdin", false, "Read an existing gagt1_* device token from stdin (non-interactive; avoids plaintext CLI flags)")
	openBrowser := fs.Bool("open", false, "Open the pairing verification URL in the default browser")
	ephemeral := fs.Bool("ephemeral", false, "Register as an ephemeral node auto-revoked after offline TTL")
	offlineGCSecs := fs.Int64("offline-gc-seconds", 0, "Optional ephemeral offline GC TTL in seconds (300..86400)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	origConsoleURL := strings.TrimRight(strings.TrimSpace(cfg.ConsoleURL), "/")
	if normOrig, oErr := protocol.ValidateConsoleURL(cfg.ConsoleURL); oErr == nil {
		origConsoleURL = normOrig
	}
	if *consoleURL != "" {
		cfg.ConsoleURL = *consoleURL
	}
	if *name != "" {
		cfg.AgentName = *name
	}
	if *maxMode != "" {
		cfg.MaxMode = *maxMode
	}
	if *allowUnsandboxed {
		cfg.AllowUnsandboxed = true
	}
	normURL, err := protocol.ValidateConsoleURL(cfg.ConsoleURL)
	if err != nil {
		return err
	}
	cfg.ConsoleURL = normURL

	tier := agent.DetectDefaultSandboxTier(cfg.AllowUnsandboxed, hasBinary("bwrap"))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rawAuthKey := ""
	if strings.TrimSpace(*authKeyFile) != "" {
		var kErr error
		rawAuthKey, kErr = agent.ReadAuthKeyFile(*authKeyFile)
		if kErr != nil {
			return kErr
		}
	} else if envKey := strings.TrimSpace(os.Getenv("GRAFT_AUTH_KEY")); envKey != "" {
		rawAuthKey = envKey
	}

	var (
		tok            protocol.DeviceTokenResponse
		approvalStatus string
		isEphemeral    bool
	)
	if *tokenStdin {
		line, sErr := bufio.NewReader(os.Stdin).ReadString('\n')
		if sErr != nil && strings.TrimSpace(line) == "" {
			return fmt.Errorf("failed to read token from stdin: %w", sErr)
		}
		rawTok := strings.TrimSpace(line)
		if !strings.HasPrefix(rawTok, protocol.AgentTokenPrefix) {
			return errors.New("token from stdin must start with " + protocol.AgentTokenPrefix)
		}
		if origConsoleURL != "" && origConsoleURL != cfg.ConsoleURL {
			cfg.AgentID = ""
		}
		tok = protocol.DeviceTokenResponse{
			Token:     rawTok,
			TokenType: "Bearer",
			DeviceID:  cfg.AgentID,
		}
	} else if rawAuthKey != "" {
		reg, rErr := agent.RegisterWithAuthKey(ctx, cfg.ConsoleURL, rawAuthKey, protocol.AuthKeyRegisterRequest{
			Name:             cfg.AgentName,
			OS:               runtime.GOOS,
			Arch:             runtime.GOARCH,
			Version:          version,
			SandboxTier:      tier,
			MaxMode:          cfg.MaxMode,
			Capabilities:     cfg.Capabilities.AgentCapabilities,
			Labels:           cfg.Labels,
			NodeLabels:       cfg.NodeLabels,
			HardwareSummary:  agent.ProbeHardware(ctx),
			Ephemeral:        *ephemeral,
			OfflineGCSeconds: *offlineGCSecs,
			CapVer:           protocol.CapVerCurrent,
			CapabilitiesExt: []string{
				protocol.CapSSEHelloV1,
				protocol.CapPolicyPullV1,
				protocol.CapTaskKillV1,
				protocol.CapTokenRotateV1,
				protocol.CapHealthReportV1,
				protocol.CapAuthKeyV1,
			},
		})
		if rErr != nil {
			return rErr
		}
		tok = reg.DeviceTokenResponse
		approvalStatus = reg.ApprovalStatus
		isEphemeral = reg.Ephemeral
	} else {
		dc, dErr := agent.StartDevicePairing(ctx, cfg.ConsoleURL, protocol.DeviceCodeRequest{
			Name:            cfg.AgentName,
			OS:              runtime.GOOS,
			Arch:            runtime.GOARCH,
			Version:         version,
			SandboxTier:     tier,
			MaxMode:         cfg.MaxMode,
			Capabilities:    cfg.Capabilities.AgentCapabilities,
			MCPScopes:       cfg.Capabilities.EffectiveMCPScopePolicy(),
			Labels:          cfg.Labels,
			NodeLabels:      cfg.NodeLabels,
			HardwareSummary: agent.ProbeHardware(ctx),
			CapVer:          protocol.CapVerCurrent,
		})
		if dErr != nil {
			return dErr
		}
		fmt.Printf("Pairing code: %s\nOpen in browser: %s\nWaiting for approval (expires in %ds)...\n", dc.UserCode, dc.VerificationURI, dc.ExpiresIn)
		if *openBrowser {
			if bErr := agent.OpenBrowser(dc.VerificationURI); bErr != nil {
				fmt.Fprintf(os.Stderr, "warning: failed to open browser automatically: %v\n", bErr)
			}
		}

		var pErr error
		tok, pErr = agent.PollDevicePairingWithOptions(ctx, cfg.ConsoleURL, dc.DeviceCode, deviceauth.PollOptions{
			Interval:  time.Duration(dc.Interval) * time.Second,
			ExpiresIn: time.Duration(dc.ExpiresIn) * time.Second,
		})
		if pErr != nil {
			return pErr
		}
	}
	if tok.DeviceID != "" {
		cfg.AgentID = tok.DeviceID
	}
	if err := agent.SavePairedCredentials(*cfgPath, cfg, tok.Token); err != nil {
		return err
	}
	if act, _, aErr := openActivity(cfg, tok.Token, rawAuthKey); aErr != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to open local audit store: %v\n", aErr)
	} else {
		defer func() { _ = act.Close() }()
		if recErr := act.RecordOperation(agent.OperationRecord{
			Event:       "pair",
			AgentID:     cfg.AgentID,
			SandboxTier: string(tier),
			Action:      cfg.ConsoleURL,
			Status:      "ok",
		}); recErr != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to record pair audit event: %v\n", recErr)
		}
		slog.New(act.NewLogHandler(nil)).Info("paired graft-agent", "agent_id", cfg.AgentID, "console_url", cfg.ConsoleURL, "sandbox_tier", string(tier), "ephemeral", isEphemeral, "approval_status", approvalStatus)
	}
	extra := ""
	if isEphemeral {
		extra += " (ephemeral)"
	}
	if approvalStatus == "pending" {
		extra += " [pending operator approval]"
	}
	fmt.Printf("Paired agent %s (%s) with %s%s\n", cfg.AgentName, cfg.AgentID, cfg.ConsoleURL, extra)
	return nil
}

func cmdAuth(args []string) error {
	if len(args) == 0 || args[0] != "rotate" {
		return errors.New("usage: graft-agent auth rotate [--config <path>]")
	}
	fs := flag.NewFlagSet("auth rotate", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	tok, err := agent.LoadToken(cfg.TokenFile)
	if err != nil {
		return fmt.Errorf("agent not paired: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rot, err := agent.RotateTokenWithVerify(ctx, cfg.ConsoleURL, cfg.TokenFile, tok, nil)
	if err != nil {
		return err
	}
	if act, _, aErr := openActivity(cfg, tok, rot.Token); aErr == nil {
		defer func() { _ = act.Close() }()
		_ = act.RecordOperation(agent.OperationRecord{
			Event:   "token_rotate",
			AgentID: cfg.AgentID,
			Action:  cfg.ConsoleURL,
			Status:  "ok",
		})
	}
	fmt.Printf("Rotated token for %s (expires_at=%s, prev_grace_until=%s)\n",
		rot.DeviceID, rot.ExpiresAt.Format(time.RFC3339), rot.PrevTokenExpiresAt.Format(time.RFC3339))
	return nil
}

func cmdLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	tok, _ := agent.LoadToken(cfg.TokenFile)
	act, _, aErr := openActivity(cfg, tok)
	if aErr != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to open local audit store: %v\n", aErr)
	} else {
		defer func() { _ = act.Close() }()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := agent.LogoutAgent(ctx, *cfgPath, act)
	if res.RevokeErr != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to revoke remote agent token: %v\n", res.RevokeErr)
	}
	if err != nil {
		return err
	}
	fmt.Println("Logged out and removed local agent token.")
	return nil
}

func cmdRun(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runAgentLoopWithContext(ctx, args, false, nil, nil)
}

func cmdDaemon(args []string) error {
	processMode, execMode, filtered, err := agent.ParseDaemonSupervisorFlags(args)
	if err != nil {
		return err
	}
	switch processMode {
	case "single":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runAgentLoopWithContext(ctx, filtered, true, nil, nil)
	case "supervised":
		return runDaemonSupervised(filtered, execMode)
	default:
		return fmt.Errorf("invalid --process-mode %q (expected supervised or single)", processMode)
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
		case errors.Is(err, agent.ErrNotPaired):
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

func runAgentLoopWithContext(parentCtx context.Context, args []string, enableDaemonAPI bool, workerIPC *agent.IPCConn, onDCReady func(*agent.DaemonController)) error {
	name := "run"
	if enableDaemonAPI {
		name = "daemon"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	logLevel := fs.String("log-level", "", "Override log level (debug|info|warn|error)")
	reapOnShutdown := fs.Bool("reap-on-shutdown", false, "Reap active temporary cloud leases on graceful daemon shutdown")
	var (
		sockPath string
		listen   string
	)
	if enableDaemonAPI {
		fs.StringVar(&sockPath, "socket", "", "Override local IPC Unix socket or Windows named pipe path")
		fs.StringVar(&listen, "listen", "127.0.0.1:0", "Optional loopback-only HTTP LocalAPI listen address")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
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
	act, redactor, err := openActivity(cfg, tok)
	if err != nil {
		return err
	}
	defer func() { _ = act.Close() }()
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

	rt, err := agent.BuildRuntime(ctx, agent.RuntimeOptions{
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
	defer rt.Close()
	tier := rt.Tier
	adapter := rt.Adapter
	runner := rt.Runner
	stateDirInc := filepath.Join(cfg.DataDir, "state")
	incStore, incDegraded, _ := agent.OpenIncidentStore(stateDirInc, agent.DefaultLogsDir(cfg), nil)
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
		defer func() { _ = incStore.Close() }()
		incStore.SetRedactor(redactor)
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
					next.Resources.CommandTimeoutSeconds,
					&capPol,
					effAllowed,
					effProfiles,
					next.CustomCommands,
				)
			}
			rt.Bridges.ApplyResourceLimits(next.Resources)
			if rt.PluginLifecycle != nil {
				rt.PluginLifecycle.ReconcilePlugins(ctx, next)
			}
			if live := dc.Runner(); live != nil {
				runnerNext := next
				runnerNext.Capabilities.AgentCapabilities = effCaps
				live.UpdateConfigSnapshot(runnerNext)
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
				"max_memory_mb", next.Resources.MaxMemoryMB,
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

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	asJSON := fs.Bool("json", false, "Emit JSON status")
	verifyRemote := fs.Bool("verify", false, "Verify stored device token against graft-console")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	_, tokErr := agent.LoadToken(cfg.TokenFile)
	paired := tokErr == nil
	var remoteCheck *agent.TokenVerifyResult
	if *verifyRemote {
		vCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		res := agent.VerifyAgentToken(vCtx, cfg)
		cancel()
		remoteCheck = &res
	}
	tier := agent.DetectDefaultSandboxTier(cfg.AllowUnsandboxed, hasBinary("bwrap"))
	logsDir := agent.DefaultLogsDir(cfg)
	auditDB := filepath.Join(logsDir, "agent.db")
	opsCount, logsCount := 0, 0
	if act, _, aErr := openActivity(cfg); aErr != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to open local audit store: %v\n", aErr)
	} else {
		opsCount, logsCount = act.Stats()
		logsDir = act.Dir()
		auditDB = act.DBPath()
		_ = act.Close()
	}
	profiles := cfg.CommandProfiles
	if len(profiles) == 0 {
		profiles = tools.DefaultEnabledProfileIDs()
	}
	var enabledPlugins []string
	for id, pcfg := range cfg.Plugins {
		if pcfg.Enabled {
			enabledPlugins = append(enabledPlugins, id)
		}
	}
	slices.Sort(enabledPlugins)
	globalRulesPresent := false
	if gr, grErr := agent.LoadGlobalRulesSummary(cfg); grErr == nil && gr != nil {
		globalRulesPresent = true
	}
	effAuto := cfg.EffectiveAutoUpdate()
	effAuto.Mode = agent.ResolveAutoUpdateMode(cfg, effAuto.Mode)
	updState, _ := agent.LoadUpdateState(filepath.Join(cfg.DataDir, "state"))
	updSnap := updState.Snapshot(effAuto, version)
	if *asJSON {
		payload := map[string]any{
			"name":                 cfg.AgentName,
			"agent_id":             cfg.AgentID,
			"console_url":          cfg.ConsoleURL,
			"paired":               paired,
			"max_mode":             cfg.MaxMode,
			"sandbox_tier":         tier,
			"config_path":          *cfgPath,
			"logs_dir":             logsDir,
			"audit_db":             auditDB,
			"operations_count":     opsCount,
			"logs_count":           logsCount,
			"command_profiles":     profiles,
			"enabled_plugins":      enabledPlugins,
			"permissions_count":    len(cfg.Permissions),
			"global_rules_present": globalRulesPresent,
			"auto_update":          updSnap,
			"cli_only_ready":       true,
		}
		if remoteCheck != nil {
			payload["remote_verify"] = remoteCheck
		}
		return json.NewEncoder(os.Stdout).Encode(payload)
	}
	extra := ""
	if remoteCheck != nil {
		extra = fmt.Sprintf(" remote_valid=%v reachable=%v", remoteCheck.Valid, remoteCheck.Reachable)
		if remoteCheck.ErrorCode != "" {
			extra += " remote_error=" + remoteCheck.ErrorCode
		}
	}
	fmt.Printf("name=%s agent_id=%s console=%s paired=%v%s max_mode=%s sandbox_tier=%s auto_update=%s/%s profiles=%d plugins=%d permissions=%d global_rules=%v operations=%d logs=%d logs_dir=%s\n",
		cfg.AgentName, cfg.AgentID, cfg.ConsoleURL, paired, extra, cfg.MaxMode, tier, updSnap.Mode, updSnap.Track, len(profiles), len(enabledPlugins), len(cfg.Permissions), globalRulesPresent, opsCount, logsCount, logsDir)
	return nil
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	hasBwrap := hasBinary("bwrap")
	tier := agent.DetectDefaultSandboxTier(cfg.AllowUnsandboxed, hasBwrap)
	logsDir := agent.DefaultLogsDir(cfg)
	desktopDir, desktopBuilt := detectDesktopDir()
	electronStatus := "not installed (CLI-only mode fully supported)"
	if desktopDir != "" {
		if desktopBuilt {
			electronStatus = fmt.Sprintf("ready (%s)", desktopDir)
		} else {
			electronStatus = fmt.Sprintf("found, not built (%s)", desktopDir)
		}
	}
	fmt.Printf("os=%s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Printf("git=%v\n", hasBinary("git"))
	fmt.Printf("rg=%v\n", hasBinary("rg"))
	fmt.Printf("bwrap=%v\n", hasBwrap)
	fmt.Printf("sandbox_tier=%s (default run_command plugin tier: %s)\n", tier, tier.DefaultRunCommandTier())
	fmt.Printf("config=%s\n", *cfgPath)
	fmt.Printf("data_dir=%s\n", cfg.DataDir)
	fmt.Printf("logs_dir=%s\n", logsDir)
	fmt.Printf("audit_db=%s\n", filepath.Join(logsDir, "agent.db"))
	fmt.Printf("operations_file=%s\n", filepath.Join(logsDir, "operations.jsonl"))
	fmt.Printf("log_file=%s\n", filepath.Join(logsDir, "agent.log"))
	globalRulesStatus := "absent"
	if gr, grErr := agent.LoadGlobalRulesSummary(cfg); grErr != nil {
		globalRulesStatus = fmt.Sprintf("error (%v)", grErr)
	} else if gr != nil {
		globalRulesStatus = fmt.Sprintf("loaded (%d bytes, truncated=%v)", gr.Bytes, gr.Truncated)
	}
	profiles := cfg.CommandProfiles
	if len(profiles) == 0 {
		profiles = tools.DefaultEnabledProfileIDs()
	}
	fmt.Printf("command_profiles=%s\n", strings.Join(profiles, ","))
	wired := agent.DefaultWiredBridges()
	hasGit := hasBinary("git")
	if !hasGit {
		wired.HasForker = false
		wired.HasGitHub = false
		wired.HasGitLab = false
		wired.HasFleetSync = false
	}
	stateDir := filepath.Join(cfg.DataDir, "state")
	if _, statErr := os.Stat(filepath.Join(stateDir, "git-hosts.enc")); statErr == nil {
		if _, gErr := agent.NewGitHostStore(stateDir); gErr != nil {
			wired.HasGitHub = false
			wired.HasGitLab = false
			wired.HasFleetSync = false
			fmt.Printf("git_host_store=error (%v)\n", gErr)
		}
	}
	wiredCount := 0
	for _, ok := range []bool{
		wired.HasForker, wired.HasGitHub, wired.HasGitLab, wired.HasInitEnv,
		wired.HasRemoteRunner, wired.HasFleetStore, wired.HasFleetSync, wired.HasReviews,
	} {
		if ok {
			wiredCount++
		}
	}
	fmt.Printf("wired_bridges=%d/8 (forker=%v github=%v gitlab=%v init_env=%v remote_runner=%v fleet_store=%v fleet_sync=%v reviews=%v)\n",
		wiredCount, wired.HasForker, wired.HasGitHub, wired.HasGitLab, wired.HasInitEnv,
		wired.HasRemoteRunner, wired.HasFleetStore, wired.HasFleetSync, wired.HasReviews)
	unwired := agent.UnwiredCapabilities(cfg.Capabilities.AgentCapabilities, wired)
	if len(unwired) > 0 {
		fmt.Printf("unwired_capabilities=%s\n", strings.Join(unwired, ","))
	} else {
		fmt.Println("unwired_capabilities=none")
	}
	fmt.Printf("permissions_rules=%d\n", len(cfg.Permissions))
	fmt.Printf("plugins_configured=%d\n", len(cfg.Plugins))
	fmt.Printf("global_rules=%s (%s)\n", agent.DefaultGlobalRulesPath(cfg), globalRulesStatus)
	fmt.Printf("electron_ui=%s\n", electronStatus)
	effAuto := cfg.EffectiveAutoUpdate()
	effAuto.Mode = agent.ResolveAutoUpdateMode(cfg, effAuto.Mode)
	updState, _ := agent.LoadUpdateState(filepath.Join(cfg.DataDir, "state"))
	updSnap := updState.Snapshot(effAuto, version)
	fmt.Printf("auto_update=mode:%s track:%s state:%s interval:%dh\n", updSnap.Mode, updSnap.Track, updSnap.State, updSnap.CheckIntervalHours)
	hwCtx, hwCancel := context.WithTimeout(context.Background(), 3*time.Second)
	hw := agent.ProbeHardware(hwCtx)
	hwCancel()
	if hw != nil {
		gpuDesc := "none"
		if hw.GPU {
			gpuDesc = strings.TrimSpace(hw.GPUVendor + "/" + hw.GPUModel)
			if hw.VRAMMB > 0 {
				gpuDesc = fmt.Sprintf("%s (%dMiB)", gpuDesc, hw.VRAMMB)
			}
		}
		fmt.Printf("hardware_summary=cpu:%d mem:%dGiB gpu:%s\n", hw.CPUCores, hw.MemoryGB, gpuDesc)
	}
	effLabels := agent.EffectiveNodeLabels(cfg, tier, hw)
	if len(effLabels) > 0 {
		lKeys := make([]string, 0, len(effLabels))
		for k := range effLabels {
			lKeys = append(lKeys, k)
		}
		slices.Sort(lKeys)
		pairs := make([]string, 0, len(lKeys))
		for _, k := range lKeys {
			pairs = append(pairs, k+"="+effLabels[k])
		}
		fmt.Printf("effective_labels=%s\n", strings.Join(pairs, ","))
	} else {
		fmt.Println("effective_labels=none")
	}
	return nil
}

func cmdNetcheck(args []string) error {
	fs := flag.NewFlagSet("netcheck", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	consoleURL := fs.String("console", "", "Override console URL")
	asJSON := fs.Bool("json", false, "Emit JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	target := cfg.ConsoleURL
	if strings.TrimSpace(*consoleURL) != "" {
		target = strings.TrimSpace(*consoleURL)
	}
	tok, _ := agent.LoadToken(cfg.TokenFile)
	tier := agent.DetectDefaultSandboxTier(cfg.AllowUnsandboxed, hasBinary("bwrap"))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rep := agent.RunNetcheck(ctx, agent.NetcheckOptions{
		ConsoleURL:    target,
		Token:         tok,
		ClientVersion: version,
		SandboxTier:   tier,
		Timeout:       10 * time.Second,
	})
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	fmt.Print(agent.FormatNetcheck(rep))
	return nil
}

func cmdBugreport(args []string) error {
	fs := flag.NewFlagSet("bugreport", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	outPath := fs.String("out", "", "Write redacted diagnostic bundle to file (0600)")
	noNetcheck := fs.Bool("no-netcheck", false, "Skip live network probe")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	tok, _ := agent.LoadToken(cfg.TokenFile)
	tier := agent.DetectDefaultSandboxTier(cfg.AllowUnsandboxed, hasBinary("bwrap"))
	var nc *agent.NetcheckReport
	var warnings []string
	if !*noNetcheck && strings.TrimSpace(cfg.ConsoleURL) != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		rep := agent.RunNetcheck(ctx, agent.NetcheckOptions{
			ConsoleURL:    cfg.ConsoleURL,
			Token:         tok,
			ClientVersion: version,
			SandboxTier:   tier,
			Timeout:       8 * time.Second,
		})
		cancel()
		nc = &rep
		warnings = rep.Warnings
	}
	if tok == "" {
		warnings = append(warnings, protocol.HealthNotPaired)
	}
	extraSecrets := []string{tok}
	deps := make(map[string]any)
	stateDir := filepath.Join(cfg.DataDir, "state")
	if _, statErr := os.Stat(filepath.Join(stateDir, "git-hosts.enc")); statErr == nil {
		if gs, gErr := agent.NewGitHostStore(stateDir); gErr == nil {
			extraSecrets = append(extraSecrets, gs.SecretsForRedaction()...)
			deps["git_hosts"] = map[string]any{"status": "ok", "accounts": len(gs.List())}
		} else {
			deps["git_hosts"] = map[string]any{"status": "degraded", "error": "vault_unreadable"}
		}
	}
	if nc != nil {
		status := "ok"
		if !nc.Healthz.OK {
			status = "down"
		} else if !nc.Meta.OK || !nc.SSE.OK {
			status = "degraded"
		}
		deps[toolspec.DomainConsoleHTTP] = map[string]any{
			"status":     status,
			"healthz_ok": nc.Healthz.OK,
			"meta_ok":    nc.Meta.OK,
			"sse_ok":     nc.SSE.OK,
		}
	}
	var recent []agent.OperationRecord
	logsDir := agent.DefaultLogsDir(cfg)
	if act, _, aErr := openActivity(cfg, extraSecrets...); aErr == nil {
		if recs, _, qErr := act.QueryOperations(agent.OperationFilter{Limit: 20}); qErr == nil {
			recent = recs
		}
		logsDir = act.Dir()
		_ = act.Close()
	}
	res, err := agent.GenerateBugreport(agent.BugreportInput{
		Config:        cfg,
		ClientVersion: version,
		SandboxTier:   string(tier),
		Netcheck:      nc,
		Warnings:      protocol.SanitizeHealthCodes(warnings),
		RecentCalls:   recent,
		LogPath:       filepath.Join(logsDir, "agent.log"),
		IncidentsPath: filepath.Join(stateDir, "incidents.jsonl"),
		Dependencies:  deps,
		ExtraSecrets:  extraSecrets,
		OutPath:       *outPath,
	})
	if err != nil {
		return err
	}
	if res.OutPath != "" {
		fmt.Printf("report_id=%s written=%s\n", res.ReportID, res.OutPath)
		return nil
	}
	fmt.Print(res.Content)
	return nil
}

func cmdIncidents(args []string) error {
	fs := flag.NewFlagSet("incidents", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	limit := fs.Int("limit", 30, "Maximum number of incidents to display")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	st, degraded, err := agent.OpenIncidentStore(filepath.Join(cfg.DataDir, "state"), agent.DefaultLogsDir(cfg), nil)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	items := st.List(*limit)
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"degraded":  degraded,
			"pending":   st.PendingCount(),
			"incidents": items,
		})
	}
	if len(items) == 0 {
		fmt.Println("No incidents recorded.")
		return nil
	}
	for _, inc := range items {
		fmt.Printf("%s [%s/%s] source=%s domain=%s class=%s summary=%s repeat=%d\n",
			inc.OccurredAt.Format(time.RFC3339), inc.Severity, inc.Kind, inc.Source, inc.Domain, inc.ErrorClass, inc.SummaryCode, max(1, inc.RepeatCount))
	}
	return nil
}

func requestDaemonUpdateAction(cfg agent.Config, apply bool) error {
	info, err := agent.ReadDaemonRuntimeInfo(filepath.Join(cfg.DataDir, "state"))
	if err != nil {
		return fmt.Errorf("daemon not running (%w); omit --now to update directly", err)
	}
	path := "/local/v1/update/check"
	if apply {
		path = "/local/v1/update/apply"
	}
	var (
		client   *http.Client
		endpoint string
		authHdr  string
	)
	if info.Addr != "" && info.Token != "" {
		client = &http.Client{Timeout: 5 * time.Second}
		endpoint = "http://" + info.Addr + path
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
		endpoint = "http://localhost" + path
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
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("daemon rejected update request (HTTP %d)", resp.StatusCode)
	}
	fmt.Printf("Requested update %s on daemon pid=%d\n", map[bool]string{true: "apply", false: "check"}[apply], info.PID)
	return nil
}

func cmdUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	track := fs.String("track", "", "Release track (stable|canary; defaults to config)")
	checkOnly := fs.Bool("check", false, "Check for updates without replacing the binary")
	showStatus := fs.Bool("status", false, "Show persisted auto-update state without network calls")
	triggerNow := fs.Bool("now", false, "Ask running graft-agent daemon to check/apply immediately")
	doRollback := fs.Bool("rollback", false, "Restore previous backup binary (.old) and blacklist current version")
	autoUpdate := fs.String("auto-update", "", "Update policy (apply|notify|off; defaults to config/env, default apply)")
	manifestURL := fs.String("manifest-url", strings.TrimSpace(os.Getenv("GRAFT_UPDATE_MANIFEST_URL")), "HTTPS URL to signed update manifest.json")
	pubKeysRaw := fs.String("pubkey-hex", agent.DefaultUpdatePubKeys, "Comma-separated hex-encoded Ed25519 release public keys")
	asJSON := fs.Bool("json", false, "Emit JSON result")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	stateDir := filepath.Join(cfg.DataDir, "state")
	effAuto := cfg.EffectiveAutoUpdate()
	effTrack := strings.ToLower(strings.TrimSpace(*track))
	if effTrack == "" {
		effTrack = effAuto.Track
	}
	effMode := strings.ToLower(strings.TrimSpace(*autoUpdate))
	if effMode == "" {
		effMode = agent.ResolveAutoUpdateMode(cfg, effAuto.Mode)
	}
	effAuto.Track = effTrack
	effAuto.Mode = effMode

	if *showStatus {
		st, lErr := agent.LoadUpdateState(stateDir)
		if lErr != nil {
			return lErr
		}
		snap := st.Snapshot(effAuto, version)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(snap)
		}
		fmt.Printf("mode=%s track=%s state=%s current=%s latest=%s pending=%s last_good=%s interval=%dh\n",
			snap.Mode, snap.Track, snap.State, snap.CurrentVersion, snap.LatestVersion, snap.PendingVersion, snap.LastGoodVersion, snap.CheckIntervalHours)
		if snap.LastError != "" {
			fmt.Printf("last_error=%s\n", snap.LastError)
		}
		if len(snap.FailedVersions) > 0 {
			fmt.Printf("failed_versions=%s\n", strings.Join(snap.FailedVersions, ","))
		}
		return nil
	}

	if *doRollback {
		exe, eErr := agent.ResolveUpdateTargetPath("")
		if eErr != nil {
			return eErr
		}
		st, loadErr := agent.LoadUpdateState(stateDir)
		if loadErr != nil {
			fmt.Fprintf(os.Stderr, "warning: could not read update_state.json (%v); attempting rollback from %s.old\n", loadErr, exe)
		}
		if rbErr := agent.RollbackFromBackup(st.BackupPath, exe); rbErr != nil {
			return rbErr
		}
		if loadErr == nil {
			st.Phase = "rolled_back"
			st.LastStatus = "rolled_back"
			st.RecordFailedVersion(version)
			st.BackupPath = ""
			st.LastError = "manual rollback via CLI"
			if sErr := agent.SaveUpdateState(stateDir, st); sErr != nil {
				return fmt.Errorf("binary restored, but failed to persist rollback state: %w", sErr)
			}
		} else {
			fmt.Fprintf(os.Stderr, "warning: update_state.json was unreadable so version %s was not recorded in failed_versions\n", version)
			fmt.Printf("Rolled back %s from backup. Restart the daemon to run the restored binary.\n", exe)
			return nil
		}
		fmt.Printf("Rolled back %s from backup and blacklisted %s. Restart the daemon to run the restored binary.\n", exe, version)
		return nil
	}

	if *triggerNow {
		return requestDaemonUpdateAction(cfg, !*checkOnly && effMode == "apply")
	}

	if strings.TrimSpace(*pubKeysRaw) == "" {
		*pubKeysRaw = strings.TrimSpace(os.Getenv("GRAFT_UPDATE_PUBKEYS"))
	}
	pubKeys, err := agent.ParseEd25519PubKeys(*pubKeysRaw)
	if err != nil {
		return err
	}
	resolvedManifest := *manifestURL
	if strings.TrimSpace(resolvedManifest) == "" {
		resolvedManifest = agent.ResolveDefaultManifestURL(effAuto.ManifestURL, effTrack)
	}
	if strings.TrimSpace(resolvedManifest) == "" {
		return errors.New("manifest URL required (--manifest-url, GRAFT_UPDATE_MANIFEST_URL, or release build default)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st, _ := agent.LoadUpdateState(stateDir)
	installID, genID := agent.EnsureInstallID(&st, cfg.AgentID)
	if genID {
		_ = agent.SaveUpdateState(stateDir, st)
	}
	res, err := agent.RunSelfUpdate(ctx, agent.UpdateOptions{
		Track:           effTrack,
		CurrentVersion:  version,
		Commit:          commit,
		ManifestURL:     resolvedManifest,
		TrustedPubKeys:  pubKeys,
		ConfigPath:      *cfgPath,
		StateDir:        stateDir,
		InstallID:       installID,
		AutoUpdateMode:  effMode,
		CheckOnly:       *checkOnly,
		AllowPrerelease: effAuto.AllowPrerelease,
		FailedVersions:  st.FailedVersions,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	fmt.Printf("track=%s current=%s latest=%s update_available=%v applied=%v mode=%s\n",
		res.Track, res.CurrentVersion, res.LatestVersion, res.UpdateAvailable, res.Applied, res.Mode)
	if res.Message != "" {
		fmt.Println(res.Message)
	}
	return nil
}

func cmdConfig(args []string) error {
	action := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = args[0]
		args = args[1:]
	}
	switch action {
	case "show":
		fs := flag.NewFlagSet("config show", flag.ContinueOnError)
		cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
		if err := fs.Parse(args); err != nil {
			return err
		}
		cfg, err := agent.LoadConfig(*cfgPath)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(cfg)
	case "validate":
		fs := flag.NewFlagSet("config validate", flag.ContinueOnError)
		cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
		if err := fs.Parse(args); err != nil {
			return err
		}
		cfg, err := agent.LoadConfig(*cfgPath)
		if err != nil {
			return err
		}
		if err := agent.ValidateConfig(cfg); err != nil {
			return err
		}
		fmt.Println("config OK")
		return nil
	case "set":
		fs := flag.NewFlagSet("config set", flag.ContinueOnError)
		cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
		consoleURL := fs.String("console", "", "graft-console HTTPS base URL")
		name := fs.String("name", "", "Display label for this machine")
		maxMode := fs.String("max-mode", "", "Local permission ceiling (read|write|exec)")
		maxMemMB := fs.Int("max-memory-mb", 0, "Max memory per command (MB)")
		tmpfsMB := fs.Int("tmpfs-mb", -1, "Sandbox tmpfs size (MB, 0=auto)")
		maxDiskGB := fs.Int("max-disk-gb", 0, "Workspace disk quota (GB)")
		timeoutSec := fs.Int("timeout-seconds", 0, "Command timeout (seconds)")
		maxConc := fs.Int("max-concurrency", 0, "Max concurrent commands (1..32)")
		logLevel := fs.String("log-level", "", "Log level (debug|info|warn|error)")
		logRetDays := fs.Int("log-retention-days", 0, "Log retention days (1..3)")
		logMaxMB := fs.Int("log-max-file-mb", 0, "Max single log file size (MB, 1..100)")
		logPayload := fs.String("log-payload-mode", "", "Payload mode (metadata|preview|full)")
		autoUpdMode := fs.String("auto-update", "", "Auto-update mode (apply|notify|off)")
		autoUpdTrack := fs.String("update-track", "", "Auto-update track (stable|canary)")
		autoUpdHours := fs.Int("update-interval-hours", 0, "Auto-update check interval in hours (1..168)")
		autoUpdWindow := fs.String("update-window", "__unset__", "Optional local maintenance window HH:MM-HH:MM (empty string clears)")
		var autoStartFlag optionalBoolFlag
		fs.Var(&autoStartFlag, "auto-start", "Start graft-agent automatically on OS login (--auto-start=true|false, default false)")
		var roleFlags repeatableStringFlag
		fs.Var(&roleFlags, "role", "Add standard node role label (repeatable: light-dev|dev|compute|gpu|build|review|pr)")
		var labelFlags repeatableStringFlag
		fs.Var(&labelFlags, "label", "Set K8s-style node label k=v (repeatable)")
		var unsetLabelFlags repeatableStringFlag
		fs.Var(&unsetLabelFlags, "unset-label", "Remove K8s-style node label key or standard role (repeatable)")
		addRoot := fs.String("add-allowed-root", "", "Append an absolute allowed root directory")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected positional arguments: %v (hint: use --auto-start=true or --auto-start=false)", fs.Args())
		}
		cfg, err := agent.LoadConfig(*cfgPath)
		if err != nil {
			return err
		}
		prevAutoStart := cfg.AutoStart
		if *consoleURL != "" {
			cfg.ConsoleURL = *consoleURL
		}
		if *name != "" {
			cfg.AgentName = *name
		}
		if *maxMode != "" {
			cfg.MaxMode = *maxMode
		}
		if *maxMemMB > 0 {
			cfg.Resources.MaxMemoryMB = *maxMemMB
		}
		if *tmpfsMB >= 0 {
			cfg.Resources.TmpfsMB = *tmpfsMB
		}
		if *maxDiskGB > 0 {
			cfg.Resources.MaxDiskGB = *maxDiskGB
		}
		if *timeoutSec > 0 {
			cfg.Resources.CommandTimeoutSeconds = *timeoutSec
		}
		if *maxConc > 0 {
			cfg.MaxExecConcurrency = *maxConc
		}
		if *logLevel != "" {
			cfg.Logging.Level = *logLevel
		}
		if *logRetDays > 0 {
			cfg.Logging.RetentionDays = *logRetDays
		}
		if *logMaxMB > 0 {
			cfg.Logging.MaxFileMB = *logMaxMB
		}
		if *logPayload != "" {
			cfg.Logging.PayloadMode = *logPayload
		}
		if *autoUpdMode != "" || *autoUpdTrack != "" || *autoUpdHours > 0 || *autoUpdWindow != "__unset__" {
			if cfg.AutoUpdate == nil {
				cfg.AutoUpdate = &agent.AutoUpdateConfig{}
			}
			if *autoUpdMode != "" {
				cfg.AutoUpdate.Mode = strings.ToLower(strings.TrimSpace(*autoUpdMode))
			}
			if *autoUpdTrack != "" {
				cfg.AutoUpdate.Track = strings.ToLower(strings.TrimSpace(*autoUpdTrack))
			}
			if *autoUpdHours > 0 {
				cfg.AutoUpdate.CheckIntervalHours = *autoUpdHours
			}
			if *autoUpdWindow != "__unset__" {
				cfg.AutoUpdate.MaintenanceWindow = strings.TrimSpace(*autoUpdWindow)
			}
		}
		if autoStartFlag.set {
			cfg.AutoStart = autoStartFlag.val
		}
		if strings.TrimSpace(*addRoot) != "" {
			rawRoot := strings.TrimSpace(*addRoot)
			if strings.ContainsRune(rawRoot, '\x00') || !filepath.IsAbs(rawRoot) {
				return fmt.Errorf("agent: --add-allowed-root %q must be an absolute path", *addRoot)
			}
			clean := filepath.Clean(rawRoot)
			found := false
			for _, r := range cfg.AllowedRoots {
				if r == clean {
					found = true
					break
				}
			}
			if !found {
				cfg.AllowedRoots = append(cfg.AllowedRoots, clean)
			}
		}
		if len(roleFlags) > 0 || len(labelFlags) > 0 || len(unsetLabelFlags) > 0 {
			if cfg.NodeLabels == nil {
				cfg.NodeLabels = make(map[string]string)
			}
			for _, rawRole := range roleFlags {
				role := strings.ToLower(strings.TrimSpace(rawRole))
				if !nodelabels.IsStandardRole(role) {
					return fmt.Errorf("agent: invalid --role %q (expected one of: %s)", rawRole, strings.Join(nodelabels.StandardRoles(), ", "))
				}
				cfg.NodeLabels[nodelabels.RolePrefix+role] = "true"
			}
			for _, rawKV := range labelFlags {
				k, v, ok := strings.Cut(rawKV, "=")
				if !ok {
					return fmt.Errorf("agent: --label %q must be in k=v format", rawKV)
				}
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				if err := nodelabels.ValidateKey(k); err != nil {
					return fmt.Errorf("agent: --label %q: %w", rawKV, err)
				}
				if nodelabels.IsSystemKey(k) {
					return fmt.Errorf("agent: --label %q cannot override read-only system probe key", rawKV)
				}
				if err := nodelabels.ValidateValue(v); err != nil {
					return fmt.Errorf("agent: --label %q: %w", rawKV, err)
				}
				cfg.NodeLabels[k] = v
			}
			for _, rawUnset := range unsetLabelFlags {
				k := strings.TrimSpace(rawUnset)
				delete(cfg.NodeLabels, k)
				if nodelabels.IsStandardRole(k) {
					delete(cfg.NodeLabels, nodelabels.RolePrefix+strings.ToLower(k))
				}
			}
			if len(cfg.NodeLabels) == 0 {
				cfg.NodeLabels = nil
			}
		}
		if err := agent.ValidateConfig(cfg); err != nil {
			return err
		}
		var (
			reconciledAutoStart bool
			svcMgrCLI           *agent.ServiceManager
			svcCfgCLI           agent.ServiceConfig
		)
		if autoStartFlag.set {
			absCfgPath, aErr := filepath.Abs(*cfgPath)
			if aErr != nil {
				return aErr
			}
			svcMgrCLI = &agent.ServiceManager{UID: os.Getuid()}
			svcCfgCLI = agent.ServiceConfig{
				ConfigPath: absCfgPath,
				LogsDir:    agent.DefaultLogsDir(cfg),
			}
			svcCtx, svcCancel := context.WithTimeout(context.Background(), 20*time.Second)
			svcSt, svcErr := agent.ReconcileAutoStart(svcCtx, svcMgrCLI, svcCfgCLI, cfg.AutoStart)
			svcCancel()
			if svcErr != nil {
				return fmt.Errorf("failed to update OS auto-start (config not saved): %w", svcErr)
			}
			reconciledAutoStart = cfg.AutoStart != prevAutoStart
			fmt.Printf("auto_start=%t platform=%s installed=%t\n", cfg.AutoStart, svcSt.Platform, svcSt.Installed)
		}
		if err := agent.SaveConfig(*cfgPath, cfg); err != nil {
			if reconciledAutoStart {
				rbCtx, rbCancel := context.WithTimeout(context.Background(), 10*time.Second)
				if _, rbErr := agent.ReconcileAutoStart(rbCtx, svcMgrCLI, svcCfgCLI, prevAutoStart); rbErr != nil {
					fmt.Fprintf(os.Stderr, "warning: failed to roll back auto_start=%t: %v\n", prevAutoStart, rbErr)
				}
				rbCancel()
			}
			return err
		}
		if act, _, aErr := openActivity(cfg); aErr != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to open local audit store: %v\n", aErr)
		} else {
			if recErr := act.RecordOperation(agent.OperationRecord{
				Event:   "config_update",
				AgentID: cfg.AgentID,
				Action:  "cli",
				Status:  "ok",
			}); recErr != nil {
				fmt.Fprintf(os.Stderr, "warning: failed to record config_update audit event: %v\n", recErr)
			}
			_ = act.Close()
		}
		fmt.Printf("Saved config to %s\n", *cfgPath)
		return nil
	default:
		return fmt.Errorf("unknown config subcommand %q (expected show or set)", action)
	}
}

func cmdHistory(args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	limit := fs.Int("limit", 50, "Max operation records to return")
	view := fs.String("view", "ops", "Audit view (ops|sessions|commands|files|prs)")
	tool := fs.String("tool", "", "Filter by tool or event name")
	status := fs.String("status", "", "Filter by status (ok|completed|error|killed|submitted|updated|merged)")
	sessionID := fs.String("session", "", "Filter by session_id")
	workspaceID := fs.String("workspace", "", "Filter by workspace_id")
	repo := fs.String("repo", "", "Filter by repo")
	pathFilter := fs.String("path", "", "Filter file accesses by path substring")
	accessKind := fs.String("kind", "", "Filter file accesses by kind (read|write|edit|move|delete|search|git)")
	query := fs.String("q", "", "Substring search query")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	clear := fs.Bool("clear", false, "Clear local operation history")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	existingTok, _ := agent.LoadToken(cfg.TokenFile)
	act, _, err := openActivity(cfg, existingTok)
	if err != nil {
		return err
	}
	defer func() { _ = act.Close() }()
	if *clear {
		if err := act.ClearOperations(); err != nil {
			return err
		}
		fmt.Printf("Cleared local operation history in %s\n", act.DBPath())
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(*view)) {
	case "sessions":
		items, total, err := act.QuerySessions(agent.SessionFilter{
			Limit: *limit, WorkspaceID: *workspaceID, Repo: *repo, Status: *status,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"sessions": items, "total": total, "db_path": act.DBPath()})
		}
		if len(items) == 0 {
			fmt.Printf("No session records found (%s).\n", act.DBPath())
			return nil
		}
		for _, s := range items {
			fmt.Printf("%s  %-16s  %-16s  ops=%-3d cmd=%-3d files=%-3d prs=%-2d  %s\n",
				s.LastActiveAt.UTC().Format(time.RFC3339), s.SessionID, s.Repo, s.OpCount, s.CmdCount, s.FileCount, s.PRCount, s.Branch)
		}
		fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.DBPath())
		return nil
	case "commands":
		items, total, err := act.QueryCommands(agent.CommandFilter{
			Limit: *limit, SessionID: *sessionID, WorkspaceID: *workspaceID, Status: *status, Query: *query,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"commands": items, "total": total, "db_path": act.DBPath()})
		}
		if len(items) == 0 {
			fmt.Printf("No command records found (%s).\n", act.DBPath())
			return nil
		}
		for _, c := range items {
			fmt.Printf("%s  %-8s  exit=%-3d  %4dms  %-10s  %s\n",
				c.FinishedAt.UTC().Format(time.RFC3339), c.Status, c.ExitCode, c.DurationMS, c.Runner, c.ArgvPreview)
		}
		fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.DBPath())
		return nil
	case "files":
		items, total, err := act.QueryFileAccesses(agent.FileAccessFilter{
			Limit: *limit, SessionID: *sessionID, WorkspaceID: *workspaceID, Path: *pathFilter, AccessKind: *accessKind,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"files": items, "total": total, "db_path": act.DBPath()})
		}
		if len(items) == 0 {
			fmt.Printf("No file access records found (%s).\n", act.DBPath())
			return nil
		}
		for _, f := range items {
			fmt.Printf("%s  %-6s  %-16s  %s\n",
				f.CreatedAt.UTC().Format(time.RFC3339), f.AccessKind, f.SessionID, f.Path)
		}
		fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.DBPath())
		return nil
	case "prs":
		items, total, err := act.QueryPullRequests(agent.PRFilter{
			Limit: *limit, SessionID: *sessionID, WorkspaceID: *workspaceID, Repo: *repo, Status: *status,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"pull_requests": items, "total": total, "db_path": act.DBPath()})
		}
		if len(items) == 0 {
			fmt.Printf("No pull request records found (%s).\n", act.DBPath())
			return nil
		}
		for _, pr := range items {
			fmt.Printf("%s  %-9s  #%-4d  %-20s  %s  %s\n",
				pr.UpdatedAt.UTC().Format(time.RFC3339), pr.Status, pr.PRNumber, pr.Repo, pr.Branch, pr.PRURL)
		}
		fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.DBPath())
		return nil
	case "ops", "":
	default:
		return fmt.Errorf("unknown --view %q (expected ops|sessions|commands|files|prs)", *view)
	}
	items, total, err := act.QueryOperations(agent.OperationFilter{
		Limit:     *limit,
		Tool:      *tool,
		Status:    *status,
		SessionID: *sessionID,
		Query:     *query,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"operations": items,
			"total":      total,
			"path":       act.OperationsPath(),
			"db_path":    act.DBPath(),
		})
	}
	if len(items) == 0 {
		fmt.Printf("No operation records found (%s).\n", act.DBPath())
		return nil
	}
	for _, op := range items {
		label := op.Event
		if op.Tool != "" {
			label = op.Event + ":" + op.Tool
		}
		detail := op.ArgvPreview
		if detail == "" {
			detail = op.Action
		}
		if op.ErrorCode != "" {
			detail = op.ErrorCode + " " + detail
		}
		fmt.Printf("%s  %-10s  %-26s  %4dms  %s\n",
			op.Timestamp.UTC().Format(time.RFC3339),
			op.Status,
			label,
			op.DurationMS,
			strings.TrimSpace(detail),
		)
	}
	fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.DBPath())
	return nil
}

func formatLogEntryText(e agent.LogEntry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %-5s  %s", e.Time.UTC().Format(time.RFC3339), e.Level, e.Msg)
	if len(e.Attrs) > 0 {
		if raw, err := json.Marshal(e.Attrs); err == nil {
			b.WriteString("  ")
			b.Write(raw)
		}
	}
	return b.String()
}

func cmdLogs(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	lines := fs.Int("lines", 100, "Number of recent log entries to show")
	level := fs.String("level", "", "Minimum log level (debug|info|warn|error)")
	query := fs.String("q", "", "Substring search query")
	follow := fs.Bool("follow", false, "Stream newly appended log entries")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	clear := fs.Bool("clear", false, "Clear local structured log files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	existingTok, _ := agent.LoadToken(cfg.TokenFile)
	act, _, err := openActivity(cfg, existingTok)
	if err != nil {
		return err
	}
	defer func() { _ = act.Close() }()
	if *clear {
		if err := act.ClearLogs(); err != nil {
			return err
		}
		fmt.Printf("Cleared local agent logs in %s\n", act.LogPath())
		return nil
	}
	items, total, err := act.QueryLogs(agent.LogFilter{
		Limit: *lines,
		Level: *level,
		Query: *query,
	})
	if err != nil {
		return err
	}
	if *asJSON && !*follow {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"logs":  items,
			"total": total,
			"path":  act.LogPath(),
		})
	}
	// Print chronological order for log reading.
	for i := len(items) - 1; i >= 0; i-- {
		if *asJSON {
			if err := json.NewEncoder(os.Stdout).Encode(items[i]); err != nil {
				return err
			}
		} else {
			fmt.Println(formatLogEntryText(items[i]))
		}
	}
	if !*follow {
		if len(items) == 0 {
			fmt.Printf("No log entries found (%s).\n", act.LogPath())
		} else {
			fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.LogPath())
		}
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var encodeErr error
	err = act.FollowLogs(ctx, *level, *query, func(e agent.LogEntry) {
		if encodeErr != nil {
			return
		}
		if *asJSON {
			if encErr := json.NewEncoder(os.Stdout).Encode(e); encErr != nil {
				encodeErr = encErr
				stop()
			}
		} else {
			fmt.Println(formatLogEntryText(e))
		}
	})
	if encodeErr != nil {
		return encodeErr
	}
	return err
}

func cmdUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	desktopOverride := fs.String("desktop-dir", "", "Path to graft-client/desktop directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*desktopOverride) != "" {
		_ = os.Setenv("GRAFT_AGENT_DESKTOP_DIR", strings.TrimSpace(*desktopOverride))
	}
	dir, built := detectDesktopDir()
	if dir == "" {
		return errors.New("optional Electron desktop UI is not installed; CLI-only mode works standalone (use `status`, `config`, `run`, `history`, `logs`). Set GRAFT_AGENT_DESKTOP_DIR or see PLAYBOOK.md to install Electron UI")
	}
	if !built {
		return fmt.Errorf("electron desktop UI found at %s but not built yet; run `cd %s && pnpm install && pnpm run build` first (CLI-only mode works standalone)", dir, dir)
	}
	electronBin := filepath.Join(dir, "node_modules", ".bin", "electron")
	if runtime.GOOS == "windows" {
		if _, err := os.Stat(electronBin + ".cmd"); err == nil {
			electronBin += ".cmd"
		}
	}
	if _, err := os.Stat(electronBin); err != nil {
		if found, lErr := exec.LookPath("electron"); lErr == nil {
			electronBin = found
		} else {
			return fmt.Errorf("electron executable not found under %s/node_modules/.bin; run `pnpm install` in %s", dir, dir)
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(electronBin, ".")
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(),
		"GRAFT_AGENT_BIN="+self,
		"GRAFT_AGENT_CONFIG="+*cfgPath,
	)
	return cmd.Run()
}

func cmdUIAPI(args []string) error {
	fs := flag.NewFlagSet("ui-api", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	listen := fs.String("listen", "127.0.0.1:0", "Loopback-only HTTP listen address")
	tokenStdin := fs.Bool("token-stdin", false, "Read ephemeral bearer token from stdin (used by Electron desktop)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !agent.IsLoopbackBind(*listen) {
		return fmt.Errorf("refusing non-loopback bind %q for ui-api", *listen)
	}
	token := strings.TrimSpace(os.Getenv("GRAFT_AGENT_UI_TOKEN"))
	if *tokenStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			return fmt.Errorf("failed to read token from stdin: %w", err)
		}
		token = strings.TrimSpace(line)
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	gitStore, err := agent.NewGitHostStore(filepath.Join(cfg.DataDir, "state"))
	if err != nil {
		return err
	}
	existingTok, _ := agent.LoadToken(cfg.TokenFile)
	act, _, err := openActivity(cfg, existingTok)
	if err != nil {
		return err
	}
	defer func() { _ = act.Close() }()
	api, err := agent.NewLocalAPIServer(*cfgPath, token, version, hasBinary("bwrap"), gitStore)
	if err != nil {
		return err
	}
	api.SetActivityStore(act)
	if uiInc, _, incErr := agent.OpenIncidentStore(filepath.Join(cfg.DataDir, "state"), agent.DefaultLogsDir(cfg), nil); incErr == nil && uiInc != nil {
		defer func() { _ = uiInc.Close() }()
		api.SetIncidentStore(uiInc)
	}
	absUICfg, absErr := filepath.Abs(*cfgPath)
	if absErr != nil {
		absUICfg = *cfgPath
	}
	api.SetServiceControl(&agent.ServiceManager{UID: os.Getuid()}, agent.ServiceConfig{
		ConfigPath: absUICfg,
		LogsDir:    agent.DefaultLogsDir(cfg),
	})
	tm := agent.NewTunnelManager(*cfgPath, version, hasBinary("bwrap"), func() *agent.ActivityStore { return act })
	defer tm.Stop()
	api.SetTunnelManager(tm)

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"addr": ln.Addr().String()})

	srv := &http.Server{
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go act.RunPeriodicPrune(ctx, time.Hour)
	api.SetShutdownHandler(stop)
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func cmdService(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: graft-agent service <install|uninstall|status|start|stop> [flags]")
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("service "+action, flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	socketPath := fs.String("socket", "", "Optional Unix socket / Named Pipe path for daemon")
	listen := fs.String("listen", "", "Optional loopback TCP listen address for daemon (e.g. 127.0.0.1:0)")
	name := fs.String("name", "graft-agent", "OS user-service / task name")
	noStart := fs.Bool("no-start", false, "Register service without starting it immediately")
	printOnly := fs.Bool("print-only", false, "Print generated unit/plist/schtasks spec without modifying the OS")
	asJSON := fs.Bool("json", false, "Output status as JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	absCfg, err := filepath.Abs(*cfgPath)
	if err != nil {
		return err
	}
	svcCfg := agent.ServiceConfig{
		ServiceName: *name,
		ConfigPath:  absCfg,
		SocketPath:  *socketPath,
		ListenAddr:  *listen,
	}
	if loadedCfg, lErr := agent.LoadConfig(absCfg); lErr == nil {
		svcCfg.LogsDir = agent.DefaultLogsDir(loadedCfg)
	}
	if *printOnly {
		spec, err := agent.RenderSpec(runtime.GOOS, svcCfg)
		if err != nil {
			return err
		}
		fmt.Print(spec)
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	mgr := &agent.ServiceManager{UID: os.Getuid()}
	switch action {
	case "install":
		st, err := mgr.Install(ctx, svcCfg, !*noStart)
		if err != nil {
			return err
		}
		syncAutoStartConfig(absCfg, *name, true)
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(st)
		}
		fmt.Printf("Installed %s service %q (%s)\n", st.Platform, st.ServiceName, st.SpecPath)
		return nil
	case "uninstall":
		if err := mgr.Uninstall(ctx, svcCfg); err != nil {
			return err
		}
		syncAutoStartConfig(absCfg, *name, false)
		fmt.Printf("Uninstalled service %q\n", *name)
		return nil
	case "start":
		if err := mgr.Start(ctx, svcCfg); err != nil {
			return err
		}
		fmt.Printf("Started service %q\n", *name)
		return nil
	case "stop":
		if err := mgr.Stop(ctx, svcCfg); err != nil {
			return err
		}
		fmt.Printf("Stopped service %q\n", *name)
		return nil
	case "status":
		st, err := mgr.Status(ctx, svcCfg)
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(st)
		}
		fmt.Printf("service=%s platform=%s installed=%t running=%t\n", st.ServiceName, st.Platform, st.Installed, st.Running)
		if st.SpecPath != "" {
			fmt.Printf("spec=%s\n", st.SpecPath)
		}
		if st.Detail != "" {
			fmt.Println(st.Detail)
		}
		return nil
	default:
		return fmt.Errorf("unknown service action %q (expected install|uninstall|status|start|stop)", action)
	}
}

type optionalBoolFlag struct {
	set bool
	val bool
}

func (f *optionalBoolFlag) String() string {
	if !f.set {
		return ""
	}
	return strconv.FormatBool(f.val)
}

func (f *optionalBoolFlag) Set(s string) error {
	b, err := strconv.ParseBool(strings.TrimSpace(s))
	if err != nil {
		return err
	}
	f.set = true
	f.val = b
	return nil
}

func (f *optionalBoolFlag) IsBoolFlag() bool { return true }

type repeatableStringFlag []string

func (f *repeatableStringFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *repeatableStringFlag) Set(s string) error {
	*f = append(*f, s)
	return nil
}

func syncAutoStartConfig(cfgPath, serviceName string, enabled bool) {
	if sn := strings.TrimSpace(serviceName); sn != "" && sn != "graft-agent" {
		return
	}
	if _, err := os.Stat(cfgPath); err != nil { //nolint:gosec // user-specified agent config path
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "warning: cannot stat %s to sync auto_start=%t: %v\n", cfgPath, enabled, err)
		}
		return
	}
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to load %s to sync auto_start=%t: %v\n", cfgPath, enabled, err)
		return
	}
	if cfg.AutoStart == enabled {
		return
	}
	cfg.AutoStart = enabled
	if err := agent.SaveConfig(cfgPath, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to update auto_start=%t in %s: %v\n", enabled, cfgPath, err)
	}
}
