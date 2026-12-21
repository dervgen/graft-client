// Command graft-agent runs the cross-platform outbound local executor for the
// three-tier graft architecture (RFC-0011). It pairs with graft-console via
// RFC 8628-style Device Code auth, holds all local workspaces and credentials,
// and executes MCP tool calls locally inside OS containment.
package main

import (
	"bufio"
	"context"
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
	"strings"
	"syscall"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-client/internal/telemetry"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-client/internal/workspace"
	"github.com/dervgen/graft-client/protocol"
)

var (
	version = "0.7.1-dev"
	commit  = "dev"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "login", "pair":
		err = cmdLogin(args)
	case "logout":
		err = cmdLogout(args)
	case "run":
		err = cmdRun(args)
	case "status":
		err = cmdStatus(args)
	case "doctor":
		err = cmdDoctor(args)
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
	fmt.Fprintln(os.Stderr, "Usage: graft-agent <login|logout|run|status|doctor|ui-api|version> [flags]")
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	consoleURL := fs.String("console", "", "graft-console HTTPS base URL")
	name := fs.String("name", "", "Display label for this machine")
	maxMode := fs.String("max-mode", "", "Local permission ceiling (read|write|exec)")
	allowUnsandboxed := fs.Bool("allow-unsandboxed-exec", false, "Explicitly permit unsandboxed exec (escalates to Tier C approval)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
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

	dc, err := agent.StartDevicePairing(ctx, cfg.ConsoleURL, protocol.DeviceCodeRequest{
		Name:         cfg.AgentName,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Version:      version,
		SandboxTier:  tier,
		MaxMode:      cfg.MaxMode,
		Capabilities: cfg.Capabilities,
		Labels:       cfg.Labels,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Pairing code: %s\nOpen in browser: %s\nWaiting for approval (expires in %ds)...\n", dc.UserCode, dc.VerificationURI, dc.ExpiresIn)

	tok, err := agent.PollDevicePairing(ctx, cfg.ConsoleURL, dc.DeviceCode, time.Duration(dc.Interval)*time.Second)
	if err != nil {
		return err
	}
	cfg.AgentID = tok.DeviceID
	if err := agent.SaveToken(cfg.TokenFile, tok.Token); err != nil {
		return err
	}
	if err := agent.SaveConfig(*cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Paired agent %s (%s) with %s\n", cfg.AgentName, cfg.AgentID, cfg.ConsoleURL)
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
	if tok, err := agent.LoadToken(cfg.TokenFile); err == nil && cfg.ConsoleURL != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = agent.RevokeSelf(ctx, cfg.ConsoleURL, tok)
	}
	if err := agent.DeleteToken(cfg.TokenFile); err != nil {
		return err
	}
	fmt.Println("Logged out and removed local agent token.")
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	tok, err := agent.LoadToken(cfg.TokenFile)
	if err != nil {
		return fmt.Errorf("agent not paired (run `graft-agent login --console <url>`): %w", err)
	}
	maxMode, err := workspace.ParseMode(cfg.MaxMode)
	if err != nil {
		return err
	}
	hasBwrap := hasBinary("bwrap")
	tier := agent.DetectDefaultSandboxTier(cfg.AllowUnsandboxed, hasBwrap)

	stateDir := filepath.Join(cfg.DataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	reg, err := workspace.NewPersistentRegistry(filepath.Join(stateDir, "workspaces.json"))
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	redactor := telemetry.NewRedactor()
	redactor.RegisterSecret(tok)

	execSvc, err := tools.NewExecutor(tools.ExecutorConfig{
		Registry:           reg,
		MaxMode:            maxMode,
		DataDir:            cfg.DataDir,
		MaxExecConcurrency: cfg.MaxExecConcurrency,
		UnsafeNoSandbox:    cfg.AllowUnsandboxed,
		IsLoopbackListen:   cfg.AllowUnsandboxed,
		AllowedCommands:    cfg.AllowedCommands,
		Capabilities: tools.CapabilityPolicy{
			AllowMCPFork:        cfg.Capabilities.AllowFork,
			AllowMCPGitHub:      cfg.Capabilities.AllowGitHub,
			AllowMCPGitHubRead:  &cfg.Capabilities.AllowGitHubRead,
			AllowMCPGitHubWrite: &cfg.Capabilities.AllowGitHubWrite,
			AllowMCPInitEnv:     cfg.Capabilities.AllowInitEnv,
			AllowMCPSSH:         cfg.Capabilities.AllowSSH,
			AllowMCPColab:       cfg.Capabilities.AllowColab,
			AllowMCPFleet:       cfg.Capabilities.AllowFleet,
		},
		Logger: logger,
	})
	if err != nil {
		return err
	}
	defer execSvc.Close()

	adapter := &agent.ToolsExecutorAdapter{
		Executor:    execSvc,
		Registry:    reg,
		Redactor:    redactor,
		SandboxKind: tier,
	}
	runner, err := agent.NewRunner(cfg, tok, version, adapter, logger)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger.Info("starting graft-agent", "name", cfg.AgentName, "agent_id", cfg.AgentID, "os", runtime.GOOS, "arch", runtime.GOARCH, "sandbox_tier", string(tier))
	err = runner.Run(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	_, tokErr := agent.LoadToken(cfg.TokenFile)
	paired := tokErr == nil
	tier := agent.DetectDefaultSandboxTier(cfg.AllowUnsandboxed, hasBinary("bwrap"))
	fmt.Printf("name=%s agent_id=%s console=%s paired=%v max_mode=%s sandbox_tier=%s\n",
		cfg.AgentName, cfg.AgentID, cfg.ConsoleURL, paired, cfg.MaxMode, tier)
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
	fmt.Printf("os=%s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Printf("git=%v\n", hasBinary("git"))
	fmt.Printf("rg=%v\n", hasBinary("rg"))
	fmt.Printf("bwrap=%v\n", hasBwrap)
	fmt.Printf("sandbox_tier=%s (default run_command plugin tier: %s)\n", tier, tier.DefaultRunCommandTier())
	fmt.Printf("config=%s\n", *cfgPath)
	return nil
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
	api, err := agent.NewLocalAPIServer(*cfgPath, token, version, hasBinary("bwrap"), gitStore)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"addr": ln.Addr().String()})

	srv := &http.Server{
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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
