package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/core/deviceauth"
)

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
