package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-common/nodelabels"
)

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
		maxConc := fs.Int("max-concurrency", 0, "Max concurrent sandbox exec commands (1..32)")
		maxCallConc := fs.Int("max-call-concurrency", -1, "Max concurrent inbound tool calls (0=auto, or 8..128)")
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
		var allowRemoteViewFlag optionalBoolFlag
		fs.Var(&allowRemoteViewFlag, "allow-remote-view", "Allow direct P2P WebRTC viewing of redacted local task history (--allow-remote-view=true|false, default true)")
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
		if *maxCallConc >= 0 {
			cfg.MaxCallConcurrency = *maxCallConc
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
		if allowRemoteViewFlag.set {
			v := allowRemoteViewFlag.val
			cfg.AllowRemoteView = &v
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
		if act, aErr := openActivity(cfg); aErr != nil {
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
		// Notify a running daemon immediately so hot-reloadable settings (such as allow_remote_view) take effect without waiting for poll intervals.
		_, _, _ = tryCallDaemonSandboxAPI(*cfgPath, "POST", "/local/v1/reload", nil)
		fmt.Printf("Saved config to %s\n", *cfgPath)
		return nil
	default:
		return fmt.Errorf("unknown config subcommand %q (expected show or set)", action)
	}
}
