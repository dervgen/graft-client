package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
)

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
	auditDBPath := filepath.Join(logsDir, "agent.db")
	fmt.Printf("audit_db=%s\n", auditDBPath)
	if _, statErr := os.Stat(auditDBPath); statErr == nil {
		dbCtx, dbCancel := context.WithTimeout(context.Background(), 20*time.Second)
		dbErr := agent.VerifyAuditSQLiteIntegrity(dbCtx, auditDBPath)
		dbCancel()
		switch {
		case dbErr == nil:
			fmt.Println("audit_db_integrity=ok")
		case errors.Is(dbErr, agent.ErrAuditDBCorrupted):
			fmt.Printf("audit_db_integrity=corrupted_quarantined (%v)\n", dbErr)
		default:
			fmt.Printf("audit_db_integrity=error (%v)\n", dbErr)
		}
	} else {
		fmt.Println("audit_db_integrity=absent")
	}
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
