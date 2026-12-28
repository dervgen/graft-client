package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func cmdPlugin(args []string) error {
	if len(args) == 0 {
		printPluginUsage()
		return errors.New("missing plugin subcommand")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "catalog":
		return cmdPluginCatalog(rest)
	case "list":
		return cmdPluginList(rest)
	case "add":
		return cmdPluginAdd(rest)
	case "enable":
		return cmdPluginToggle(rest, true)
	case "disable":
		return cmdPluginToggle(rest, false)
	case "remove", "rm":
		return cmdPluginRemove(rest)
	case "doctor":
		return cmdPluginDoctor(rest)
	case "login":
		return cmdPluginLogin(rest)
	case "logout":
		return cmdPluginLogout(rest)
	case "status":
		return cmdPluginStatus(rest)
	default:
		printPluginUsage()
		return fmt.Errorf("unknown plugin subcommand %q", sub)
	}
}

func printPluginUsage() {
	fmt.Fprintln(os.Stderr, "Usage: graft-agent plugin <catalog|list|add|enable|disable|remove|doctor|login|logout|status> [flags]")
}

func cmdPluginCatalog(args []string) error {
	fs := flag.NewFlagSet("plugin catalog", flag.ContinueOnError)
	category := fs.String("category", "", "Filter by category (browser, design, dcc-3d, game-engine, aigc, docs, database, productivity, knowledge)")
	asJSON := fs.Bool("json", false, "Emit JSON catalog")
	if err := fs.Parse(args); err != nil {
		return err
	}
	doc, err := agent.LoadPluginCatalog()
	if err != nil {
		return err
	}
	cat := strings.ToLower(strings.TrimSpace(*category))
	var out []agent.PluginPreset
	for _, p := range doc.Presets {
		if cat != "" && strings.ToLower(p.Category) != cat {
			continue
		}
		out = append(out, p)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"schema_version": doc.SchemaVersion, "presets": out})
	}
	for _, p := range out {
		portInfo := ""
		if p.Bridge != nil && p.Bridge.Port > 0 {
			portInfo = fmt.Sprintf(" bridge=%s:%d", p.Bridge.Protocol, p.Bridge.Port)
		}
		fmt.Printf("%-16s %-12s %-8s %-15s tier=%-1s%s  %s\n",
			p.ID, p.Category, p.VerifiedLevel, p.Transport, p.DefaultMaxTier, portInfo, p.Name)
	}
	return nil
}

func cmdPluginList(args []string) error {
	fs := flag.NewFlagSet("plugin list", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	asJSON := fs.Bool("json", false, "Emit JSON list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"plugins": cfg.Plugins})
	}
	if len(cfg.Plugins) == 0 {
		fmt.Println("No plugins configured. Run `graft-agent plugin catalog` to browse presets.")
		return nil
	}
	ids := make([]string, 0, len(cfg.Plugins))
	for id := range cfg.Plugins {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		p := cfg.Plugins[id]
		tr := p.Transport
		if tr == "" {
			tr = agent.TransportStdio
		}
		tier := p.MaxTier
		if tier == "" {
			tier = "B"
		}
		target := p.Command
		if tr == agent.TransportStreamableHTTP {
			target = p.URL
		}
		fmt.Printf("%-16s enabled=%-5v transport=%-15s max_tier=%-1s target=%s\n", id, p.Enabled, tr, tier, target)
	}
	return nil
}

func cmdPluginAdd(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: graft-agent plugin add <preset-id|custom-id> [flags]")
	}
	presetOrID := strings.TrimSpace(args[0])
	fs := flag.NewFlagSet("plugin add", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	alias := fs.String("id", "", "Custom plugin namespace id (default: preset id)")
	enable := fs.Bool("enable", false, "Enable immediately after adding")
	transport := fs.String("transport", "", "Override transport (stdio, app_bridge, streamable_http)")
	cmdBin := fs.String("command", "", "Override executable command (avoid Windows .cmd/.bat/.ps1 shims)")
	urlStr := fs.String("url", "", "Streamable HTTP endpoint URL")
	maxTier := fs.String("max-tier", "", "Local risk tier ceiling (A, B, or C)")
	timeoutSec := fs.Int("timeout", 0, "RPC timeout in seconds (5..600)")
	maxTools := fs.Int("max-tools", 0, "Max tools exposed from this plugin (1..64)")
	authMode := fs.String("auth-mode", "", "Auth mode override (none, secret_env, secret_header, oauth2)")
	oauthClientID := fs.String("oauth-client-id", "", "Optional OAuth 2.1 client_id (leave empty for RFC 7591 DCR)")
	oauthAuthServer := fs.String("oauth-auth-server", "", "Optional OAuth 2.1 authorization server issuer URL override")
	oauthResource := fs.String("oauth-resource", "", "Optional RFC 8707 OAuth resource URI override")
	bridgePort := fs.Int("port", 0, "Override app_bridge loopback port")
	dbPath := fs.String("db-path", "", "Convenience replacement for <path-to-db> (e.g. sqlite preset)")
	var extraArgs, envFlags, secretEnvFlags, includeFlags, excludeFlags, headerEnvFlags, originFlags, oauthScopes stringSliceFlag
	fs.Var(&oauthScopes, "oauth-scope", "OAuth 2.1 scope to request (repeatable)")
	fs.Var(&extraArgs, "arg", "Append/override command arg (repeatable; replaces preset args_template when specified)")
	fs.Var(&envFlags, "env", "Non-secret child env override KEY=VALUE (repeatable)")
	fs.Var(&secretEnvFlags, "secret-env", "Host secret env reference CHILD_KEY=HOST_ENV_NAME (repeatable)")
	fs.Var(&headerEnvFlags, "secret-header-env", "HTTP secret header reference HEADER=HOST_ENV_NAME (repeatable)")
	fs.Var(&originFlags, "allowed-origin", "Allowed origin for streamable_http (repeatable)")
	fs.Var(&includeFlags, "include", "Include tool glob pattern (repeatable)")
	fs.Var(&excludeFlags, "exclude", "Exclude tool glob pattern (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	id := strings.TrimSpace(*alias)
	if id == "" {
		id = presetOrID
	}
	if err := agent.ValidatePluginID(id); err != nil {
		return err
	}

	var pcfg agent.PluginConfig
	var hint string
	preset, found, pErr := agent.FindPluginPreset(presetOrID)
	if pErr != nil {
		return pErr
	}
	if found {
		pcfg = agent.BuildPluginConfigFromPreset(preset)
		hint = preset.InstallHint
	} else {
		pcfg = agent.PluginConfig{
			Transport:      agent.TransportStdio,
			MaxTier:        "B",
			TimeoutSeconds: 60,
		}
	}

	if *transport != "" {
		tr, err := agent.NormalizePluginTransport(*transport)
		if err != nil {
			return err
		}
		pcfg.Transport = tr
	}
	if *cmdBin != "" {
		pcfg.Command = strings.TrimSpace(*cmdBin)
	}
	if *urlStr != "" {
		pcfg.URL = strings.TrimSpace(*urlStr)
	}
	if len(extraArgs) > 0 {
		pcfg.Args = slices.Clone(extraArgs)
	}
	if *dbPath != "" {
		for i, a := range pcfg.Args {
			if a == "<path-to-db>" {
				pcfg.Args[i] = *dbPath
			}
		}
	}
	if *maxTier != "" {
		pcfg.MaxTier = strings.ToUpper(strings.TrimSpace(*maxTier))
	}
	if *timeoutSec > 0 {
		pcfg.TimeoutSeconds = *timeoutSec
	}
	if *maxTools > 0 {
		pcfg.MaxTools = *maxTools
	}
	if *authMode != "" {
		normAuth, err := agent.NormalizePluginAuthMode(*authMode)
		if err != nil {
			return err
		}
		pcfg.AuthMode = normAuth
	}
	if *oauthClientID != "" || *oauthAuthServer != "" || *oauthResource != "" || len(oauthScopes) > 0 {
		if pcfg.OAuth == nil {
			pcfg.OAuth = &agent.PluginOAuthConfig{}
		}
		if *oauthClientID != "" {
			pcfg.OAuth.ClientID = strings.TrimSpace(*oauthClientID)
		}
		if *oauthAuthServer != "" {
			pcfg.OAuth.AuthServer = strings.TrimSpace(*oauthAuthServer)
		}
		if *oauthResource != "" {
			pcfg.OAuth.Resource = strings.TrimSpace(*oauthResource)
		}
		if len(oauthScopes) > 0 {
			pcfg.OAuth.Scopes = slices.Clone(oauthScopes)
		}
	}
	if *bridgePort > 0 {
		if pcfg.Bridge == nil {
			pcfg.Bridge = &agent.PluginBridgeConfig{Protocol: "tcp", Host: "127.0.0.1"}
		}
		pcfg.Bridge.Port = *bridgePort
	}
	if len(originFlags) > 0 {
		pcfg.AllowedOrigins = slices.Clone(originFlags)
	} else if *urlStr != "" {
		if u, uErr := agent.ValidatePluginURL(pcfg.URL, nil); uErr == nil {
			origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
			if !slices.Contains(pcfg.AllowedOrigins, origin) {
				pcfg.AllowedOrigins = []string{origin}
			}
		}
	}
	if len(includeFlags) > 0 {
		pcfg.IncludeTools = slices.Clone(includeFlags)
	}
	if len(excludeFlags) > 0 {
		pcfg.ExcludeTools = slices.Clone(excludeFlags)
	}
	if len(envFlags) > 0 {
		if pcfg.Env == nil {
			pcfg.Env = make(map[string]string)
		}
		for _, kv := range envFlags {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return fmt.Errorf("invalid --env %q (expected KEY=VALUE)", kv)
			}
			pcfg.Env[strings.TrimSpace(k)] = v
		}
	}
	if len(secretEnvFlags) > 0 {
		if pcfg.SecretEnv == nil {
			pcfg.SecretEnv = make(map[string]string)
		}
		for _, kv := range secretEnvFlags {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return fmt.Errorf("invalid --secret-env %q (expected CHILD_KEY=HOST_ENV_NAME)", kv)
			}
			pcfg.SecretEnv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if len(headerEnvFlags) > 0 {
		if pcfg.SecretHeaderEnv == nil {
			pcfg.SecretHeaderEnv = make(map[string]string)
		}
		for _, kv := range headerEnvFlags {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return fmt.Errorf("invalid --secret-header-env %q (expected HEADER=HOST_ENV_NAME)", kv)
			}
			pcfg.SecretHeaderEnv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	pcfg.Enabled = *enable

	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if found && strings.EqualFold(preset.ID, "playwright") && len(extraArgs) == 0 {
		entryPath, mErr := agent.MaterializeBundledPlaywright(cfg.DataDir)
		if mErr != nil {
			return mErr
		}
		pcfg.Args = []string{entryPath}
	}
	if cfg.Plugins == nil {
		cfg.Plugins = make(map[string]agent.PluginConfig)
	}
	cfg.Plugins[id] = pcfg
	if err := agent.ValidateConfig(cfg); err != nil {
		return err
	}
	if err := agent.SaveConfig(*cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("saved plugin %q (enabled=%v transport=%s max_tier=%s) to %s\n", id, pcfg.Enabled, pcfg.Transport, pcfg.MaxTier, *cfgPath)
	if hint != "" {
		fmt.Printf("setup hint: %s\n", hint)
	}
	return nil
}

func parseFlagsAnyOrder(fs *flag.FlagSet, args []string) error {
	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			flagsPart = append(flagsPart, a)
			if !strings.Contains(a, "=") {
				name := strings.TrimLeft(a, "-")
				if f := fs.Lookup(name); f != nil {
					if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !bf.IsBoolFlag() {
						if i+1 < len(args) {
							i++
							flagsPart = append(flagsPart, args[i])
						}
					}
				}
			}
			continue
		}
		posPart = append(posPart, a)
	}
	return fs.Parse(append(flagsPart, posPart...))
}

func cmdPluginToggle(args []string, enable bool) error {
	fs := flag.NewFlagSet("plugin toggle", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := parseFlagsAnyOrder(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		verb := "disable"
		if enable {
			verb = "enable"
		}
		return fmt.Errorf("usage: graft-agent plugin %s <id> [--config path]", verb)
	}
	id := strings.TrimSpace(fs.Arg(0))
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	pcfg, ok := cfg.Plugins[id]
	if !ok {
		return fmt.Errorf("plugin %q not found in %s", id, *cfgPath)
	}
	pcfg.Enabled = enable
	cfg.Plugins[id] = pcfg
	if err := agent.ValidateConfig(cfg); err != nil {
		return err
	}
	if err := agent.SaveConfig(*cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("plugin %q enabled=%v\n", id, enable)
	return nil
}

func cmdPluginRemove(args []string) error {
	fs := flag.NewFlagSet("plugin remove", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := parseFlagsAnyOrder(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: graft-agent plugin remove <id> [--config path]")
	}
	id := strings.TrimSpace(fs.Arg(0))
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if _, ok := cfg.Plugins[id]; !ok {
		return fmt.Errorf("plugin %q not found in %s", id, *cfgPath)
	}
	delete(cfg.Plugins, id)
	if err := agent.SaveConfig(*cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("removed plugin %q\n", id)
	return nil
}

type pluginDoctorEntry struct {
	ID        string   `json:"id"`
	Transport string   `json:"transport"`
	Issues    []string `json:"issues,omitempty"`
	Enabled   bool     `json:"enabled"`
	OK        bool     `json:"ok"`
}

func cmdPluginDoctor(args []string) error {
	fs := flag.NewFlagSet("plugin doctor", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	asJSON := fs.Bool("json", false, "Emit JSON report")
	if err := parseFlagsAnyOrder(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return errors.New("usage: graft-agent plugin doctor [<id>] [--config path] [--json]")
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	var ids []string
	if fs.NArg() == 1 {
		target := strings.TrimSpace(fs.Arg(0))
		if _, ok := cfg.Plugins[target]; !ok {
			return fmt.Errorf("plugin %q not found in %s", target, *cfgPath)
		}
		ids = []string{target}
	} else {
		for id := range cfg.Plugins {
			ids = append(ids, id)
		}
		slices.Sort(ids)
	}
	reports := make([]pluginDoctorEntry, 0, len(ids))
	for _, id := range ids {
		reports = append(reports, diagnosePluginWithDataDir(id, cfg.Plugins[id], cfg.DataDir))
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"plugins": reports})
	}
	if len(reports) == 0 {
		fmt.Println("No plugins configured.")
		return nil
	}
	for _, r := range reports {
		status := "ok"
		if !r.OK {
			status = "issues"
		}
		fmt.Printf("%-16s enabled=%-5v transport=%-15s status=%s\n", r.ID, r.Enabled, r.Transport, status)
		for _, issue := range r.Issues {
			fmt.Printf("  - %s\n", issue)
		}
	}
	return nil
}

func diagnosePlugin(id string, pcfg agent.PluginConfig) pluginDoctorEntry {
	return diagnosePluginWithDataDir(id, pcfg, "")
}

func diagnosePluginWithDataDir(id string, pcfg agent.PluginConfig, dataDir string) pluginDoctorEntry {
	tr, err := agent.NormalizePluginTransport(pcfg.Transport)
	entry := pluginDoctorEntry{ID: id, Enabled: pcfg.Enabled, Transport: tr, OK: true}
	if err != nil {
		entry.OK = false
		entry.Issues = append(entry.Issues, err.Error())
		return entry
	}
	if err := agent.ValidatePluginConfig(id, pcfg); err != nil {
		entry.OK = false
		entry.Issues = append(entry.Issues, err.Error())
	}
	authMode, _ := agent.NormalizePluginAuthMode(pcfg.AuthMode)
	if tr == agent.TransportStreamableHTTP {
		if _, err := agent.ValidatePluginURL(pcfg.URL, pcfg.AllowedOrigins); err != nil {
			entry.OK = false
			entry.Issues = append(entry.Issues, err.Error())
		}
		if authMode == agent.PluginAuthOAuth2 {
			store, sErr := agent.NewPluginOAuthStore(dataDir, nil)
			if sErr != nil {
				entry.OK = false
				entry.Issues = append(entry.Issues, sErr.Error())
			} else if st, stErr := store.Status(id); stErr != nil {
				entry.OK = false
				entry.Issues = append(entry.Issues, stErr.Error())
			} else if st.Status == "not_logged_in" {
				entry.OK = false
				entry.Issues = append(entry.Issues, fmt.Sprintf("oauth2 not logged in; run `graft-agent plugin login %s`", id))
			} else if st.Status == "auth_expired" {
				entry.OK = false
				entry.Issues = append(entry.Issues, fmt.Sprintf("oauth2 authentication expired; run `graft-agent plugin login %s`", id))
			}
		} else {
			headerKeys := make([]string, 0, len(pcfg.SecretHeaderEnv))
			for hdr := range pcfg.SecretHeaderEnv {
				headerKeys = append(headerKeys, hdr)
			}
			slices.Sort(headerKeys)
			for _, hdr := range headerKeys {
				envKey := pcfg.SecretHeaderEnv[hdr]
				if val, ok := os.LookupEnv(strings.TrimSpace(envKey)); !ok || strings.TrimSpace(val) == "" {
					entry.OK = false
					entry.Issues = append(entry.Issues, fmt.Sprintf("missing host env var %q for header %q", envKey, hdr))
				}
			}
		}
	} else {
		cmdName := strings.TrimSpace(pcfg.Command)
		if cmdName == "" {
			entry.OK = false
			entry.Issues = append(entry.Issues, "command is empty")
		} else if agent.IsUnsafeWindowsShim(cmdName) {
			entry.OK = false
			entry.Issues = append(entry.Issues, fmt.Sprintf("command %q is an unsafe Windows shim; use a native .exe", cmdName))
		} else if resolved, lErr := exec.LookPath(cmdName); lErr != nil {
			entry.OK = false
			entry.Issues = append(entry.Issues, fmt.Sprintf("command %q not found on PATH: %v", cmdName, lErr))
		} else if agent.IsUnsafeWindowsShim(resolved) {
			entry.OK = false
			entry.Issues = append(entry.Issues, fmt.Sprintf("command %q resolved to unsafe Windows shim %q", cmdName, resolved))
		}
		secretKeys := make([]string, 0, len(pcfg.SecretEnv))
		for childKey := range pcfg.SecretEnv {
			secretKeys = append(secretKeys, childKey)
		}
		slices.Sort(secretKeys)
		for _, childKey := range secretKeys {
			hostKey := pcfg.SecretEnv[childKey]
			if val, ok := os.LookupEnv(strings.TrimSpace(hostKey)); !ok || strings.TrimSpace(val) == "" {
				entry.OK = false
				entry.Issues = append(entry.Issues, fmt.Sprintf("missing host env var %q for secret_env[%q]", hostKey, childKey))
			}
		}
		for _, a := range pcfg.Args {
			if strings.Contains(a, "<path-to-") {
				entry.OK = false
				entry.Issues = append(entry.Issues, fmt.Sprintf("placeholder arg %q must be replaced with real path", a))
			}
		}
		if strings.EqualFold(id, "playwright") {
			pr := agent.ProbePlaywrightReadiness(dataDir, pcfg)
			if !pr.EntryExists {
				entry.OK = false
				entry.Issues = append(entry.Issues, fmt.Sprintf("entrypoint %q is not materialized yet (re-add or start playwright plugin to materialize)", pr.EntryPath))
			}
			if !pr.PackageInstalled {
				entry.OK = false
				entry.Issues = append(entry.Issues, fmt.Sprintf("playwright package is not installed; run `%s`", pr.InstallCommand))
			}
		}
	}
	if pcfg.Bridge != nil && pcfg.Bridge.Port > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := agent.ProbePluginBridge(ctx, pcfg.Bridge); err != nil {
			entry.OK = false
			entry.Issues = append(entry.Issues, err.Error()+" (is the desktop app running with its MCP addon enabled?)")
		}
		cancel()
	}
	return entry
}

func cmdPluginLogin(args []string) error {
	fs := flag.NewFlagSet("plugin login", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	noBrowser := fs.Bool("no-browser", false, "Print authorization URL instead of launching browser")
	timeoutSec := fs.Int("timeout", 180, "Browser callback timeout in seconds")
	if err := parseFlagsAnyOrder(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: graft-agent plugin login <id> [--config path] [--no-browser]")
	}
	id := strings.TrimSpace(fs.Arg(0))
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	pcfg, ok := cfg.Plugins[id]
	if !ok {
		return fmt.Errorf("plugin %q not found in %s", id, *cfgPath)
	}
	store, err := agent.NewPluginOAuthStore(cfg.DataDir, nil)
	if err != nil {
		return err
	}
	opts := agent.PluginOAuthLoginOptions{
		Timeout: time.Duration(*timeoutSec) * time.Second,
		OnAuthorizeURL: func(u string) {
			fmt.Printf("Open this URL in your browser to authorize plugin %q:\n  %s\n", id, u)
		},
	}
	if *noBrowser {
		opts.OpenBrowser = func(string) error { return nil }
	}
	rec, err := agent.LoginPluginOAuth(context.Background(), store, id, pcfg, opts)
	if err != nil {
		return err
	}
	fmt.Printf("plugin %q logged in (issuer=%s, expires_at=%s)\n", id, rec.Issuer, rec.ExpiresAt.Format(time.RFC3339))
	return nil
}

func cmdPluginLogout(args []string) error {
	fs := flag.NewFlagSet("plugin logout", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := parseFlagsAnyOrder(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: graft-agent plugin logout <id> [--config path]")
	}
	id := strings.TrimSpace(fs.Arg(0))
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if _, ok := cfg.Plugins[id]; !ok {
		return fmt.Errorf("plugin %q not found in %s", id, *cfgPath)
	}
	store, err := agent.NewPluginOAuthStore(cfg.DataDir, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := agent.LogoutPluginOAuth(ctx, store, id, nil); err != nil {
		return err
	}
	fmt.Printf("plugin %q logged out (local OAuth credentials removed)\n", id)
	return nil
}

type pluginStatusEntry struct {
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	ID         string    `json:"id"`
	Transport  string    `json:"transport"`
	AuthMode   string    `json:"auth_mode"`
	Status     string    `json:"status"`
	Issuer     string    `json:"issuer,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
	Scopes     []string  `json:"scopes,omitempty"`
	Enabled    bool      `json:"enabled"`
	HasRefresh bool      `json:"has_refresh,omitempty"`
}

func cmdPluginStatus(args []string) error {
	fs := flag.NewFlagSet("plugin status", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	asJSON := fs.Bool("json", false, "Emit JSON status report")
	if err := parseFlagsAnyOrder(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return errors.New("usage: graft-agent plugin status [<id>] [--config path] [--json]")
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	var ids []string
	if fs.NArg() == 1 {
		target := strings.TrimSpace(fs.Arg(0))
		if _, ok := cfg.Plugins[target]; !ok {
			return fmt.Errorf("plugin %q not found in %s", target, *cfgPath)
		}
		ids = []string{target}
	} else {
		for id := range cfg.Plugins {
			ids = append(ids, id)
		}
		slices.Sort(ids)
	}
	store, err := agent.NewPluginOAuthStore(cfg.DataDir, nil)
	if err != nil {
		return err
	}
	entries := make([]pluginStatusEntry, 0, len(ids))
	for _, id := range ids {
		pcfg := cfg.Plugins[id]
		tr, _ := agent.NormalizePluginTransport(pcfg.Transport)
		authMode, _ := agent.NormalizePluginAuthMode(pcfg.AuthMode)
		ent := pluginStatusEntry{
			ID:        id,
			Enabled:   pcfg.Enabled,
			Transport: tr,
			AuthMode:  authMode,
			Status:    "configured",
		}
		if authMode == agent.PluginAuthOAuth2 {
			st, stErr := store.Status(id)
			if stErr != nil {
				ent.Status = "error"
				ent.LastError = stErr.Error()
			} else {
				ent.Status = st.Status
				ent.Issuer = st.Issuer
				ent.Scopes = st.Scopes
				ent.HasRefresh = st.HasRefresh
				ent.ExpiresAt = st.ExpiresAt
				ent.LastError = st.LastError
			}
		}
		entries = append(entries, ent)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"plugins": entries})
	}
	if len(entries) == 0 {
		fmt.Println("No plugins configured.")
		return nil
	}
	for _, e := range entries {
		exp := ""
		if !e.ExpiresAt.IsZero() {
			exp = " expires=" + e.ExpiresAt.Format(time.RFC3339)
		}
		fmt.Printf("%-16s enabled=%-5v transport=%-15s auth=%-13s status=%s%s\n", e.ID, e.Enabled, e.Transport, e.AuthMode, e.Status, exp)
	}
	return nil
}
