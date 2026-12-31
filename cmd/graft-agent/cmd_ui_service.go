package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
)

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
	act, err := openActivity(cfg, existingTok)
	if err != nil {
		return err
	}
	defer func() { _ = act.Close() }()
	api, err := agent.NewLocalAPIServer(*cfgPath, token, version, hasBinary("bwrap"), gitStore)
	if err != nil {
		return err
	}
	api.SetActivityStore(act)
	if sharedDB := act.DB(); sharedDB != nil {
		uiInc := agent.NewIncidentStoreWithDB(sharedDB, filepath.Join(cfg.DataDir, "state"), nil)
		defer func() { _ = uiInc.Close() }()
		api.SetIncidentStore(uiInc)
	} else if uiInc, _, incErr := agent.OpenIncidentStore(filepath.Join(cfg.DataDir, "state"), agent.DefaultLogsDir(cfg), nil); incErr == nil && uiInc != nil {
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
