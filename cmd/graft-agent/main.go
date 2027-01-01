// Command graft-agent runs the cross-platform outbound local executor for the
// three-tier graft architecture (RFC-0011). It pairs with graft-console via
// RFC 8628-style Device Code auth, holds all local workspaces, credentials,
// operation history, and structured logs, and runs completely standalone in
// CLI-only mode (with an optional Electron desktop configuration UI).
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-common/redact"
)

var (
	version = "1.20.6-dev"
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
	case "rtc":
		err = cmdRTC(args)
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
		msg := agent.FormatErrorWithBundleGuidance(err)
		var usageErr *cliUsageError
		if errors.As(err, &usageErr) || errors.Is(err, agent.ErrConfigInvalid) {
			fmt.Fprintf(os.Stderr, "graft-agent %s failed: %s\n", sub, msg)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "graft-agent %s failed: %s\n", sub, msg)
		os.Exit(1)
	}
}

type cliUsageError struct {
	err error
}

func (e *cliUsageError) Error() string { return e.err.Error() }
func (e *cliUsageError) Unwrap() error { return e.err }

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: graft-agent <login|auth|logout|run|daemon|service|status|doctor|netcheck|bugreport|update|config|rtc|action|proposals|history|logs|plugin|workdir|sandbox|storage|ui|ui-api|version> [flags]")
	fmt.Fprintln(os.Stderr, "CLI-only mode works standalone without Electron. Run `graft-agent ui` to launch the optional desktop UI.")
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func openActivity(cfg agent.Config, extraSecrets ...string) (*agent.ActivityStore, error) {
	red := redact.NewRedactor()
	for _, s := range extraSecrets {
		if strings.TrimSpace(s) != "" {
			red.RegisterSecret(s)
		}
	}
	st, err := agent.NewCLIActivityStore(agent.DefaultLogsDir(cfg), cfg.Logging, red)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func openDaemonActivity(cfg agent.Config, extraSecrets ...string) (*agent.ActivityStore, *redact.Redactor, error) {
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
