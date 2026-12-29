package agent

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/dervgen/solum/core/atomicfile"
)

const defaultServiceName = "graft-agent"

var validServiceNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// ServiceConfig configures OS user-level background daemon installation.
// CLI-only mode remains standalone with zero Electron dependency.
type ServiceConfig struct {
	ServiceName string
	BinaryPath  string
	ConfigPath  string
	SocketPath  string
	ListenAddr  string
	HomeDir     string
	ConfigHome  string // optional XDG_CONFIG_HOME override (Linux/tests)
	LogsDir     string
}

// ServiceStatus describes the current OS user-service installation and run state.
type ServiceStatus struct {
	Platform    string `json:"platform"`
	ServiceName string `json:"service_name"`
	SpecPath    string `json:"spec_path,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Installed   bool   `json:"installed"`
	Running     bool   `json:"running"`
}

// ServiceManager installs, controls, and queries user-level OS background services.
type ServiceManager struct {
	Exec func(ctx context.Context, name string, args ...string) (string, error)
	GOOS string
	UID  int
}

func (m *ServiceManager) goos() string {
	if m != nil && m.GOOS != "" {
		return m.GOOS
	}
	return runtime.GOOS
}

func (m *ServiceManager) uid() int {
	if m != nil && m.UID >= 0 {
		return m.UID
	}
	return os.Getuid()
}

func (m *ServiceManager) run(ctx context.Context, name string, args ...string) (string, error) {
	if m != nil && m.Exec != nil {
		return m.Exec(ctx, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if wd, err := os.Getwd(); err != nil || wd == "" {
		cmd.Dir = os.TempDir()
	} else if _, err := os.Stat(wd); err != nil {
		cmd.Dir = os.TempDir()
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func normalizeServiceConfig(cfg ServiceConfig, goos string) (ServiceConfig, error) {
	if strings.TrimSpace(cfg.ServiceName) == "" {
		cfg.ServiceName = defaultServiceName
	}
	if !validServiceNameRe.MatchString(cfg.ServiceName) {
		return ServiceConfig{}, fmt.Errorf("agent: invalid service name %q", cfg.ServiceName)
	}
	if strings.TrimSpace(cfg.BinaryPath) == "" {
		exe, err := os.Executable()
		if err != nil {
			return ServiceConfig{}, fmt.Errorf("agent: resolve executable path: %w", err)
		}
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
			exe = resolved
		}
		cfg.BinaryPath = exe
	}
	if strings.TrimSpace(cfg.ConfigPath) == "" {
		cfg.ConfigPath = DefaultConfigPath()
	}
	for label, val := range map[string]string{
		"binary_path": cfg.BinaryPath,
		"config_path": cfg.ConfigPath,
		"socket_path": cfg.SocketPath,
		"listen_addr": cfg.ListenAddr,
		"home_dir":    cfg.HomeDir,
		"config_home": cfg.ConfigHome,
		"logs_dir":    cfg.LogsDir,
	} {
		if strings.ContainsAny(val, "\x00\r\n") {
			return ServiceConfig{}, fmt.Errorf("agent: %s contains invalid control characters", label)
		}
	}
	if !isAbsForOS(cfg.BinaryPath, goos) {
		return ServiceConfig{}, fmt.Errorf("agent: binary_path %q must be absolute", cfg.BinaryPath)
	}
	if !isAbsForOS(cfg.ConfigPath, goos) {
		return ServiceConfig{}, fmt.Errorf("agent: config_path %q must be absolute", cfg.ConfigPath)
	}
	if cfg.ListenAddr != "" && !IsLoopbackBind(cfg.ListenAddr) {
		return ServiceConfig{}, fmt.Errorf("agent: refusing non-loopback listen address %q", cfg.ListenAddr)
	}
	if cfg.HomeDir == "" {
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			cfg.HomeDir = home
		} else if u, uErr := user.Current(); uErr == nil && strings.TrimSpace(u.HomeDir) != "" {
			cfg.HomeDir = u.HomeDir
		}
	}
	if cfg.LogsDir == "" {
		cfg.LogsDir = filepath.Join(filepath.Dir(cfg.ConfigPath), "logs")
	}
	return cfg, nil
}

func isAbsForOS(p, goos string) bool {
	if goos == "windows" {
		if len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
			return true
		}
		return strings.HasPrefix(p, `\\`)
	}
	return strings.HasPrefix(p, "/")
}

func daemonServiceArgs(cfg ServiceConfig) []string {
	args := []string{"daemon", "--config", cfg.ConfigPath}
	if cfg.SocketPath != "" {
		args = append(args, "--socket", cfg.SocketPath)
	}
	if cfg.ListenAddr != "" {
		args = append(args, "--listen", cfg.ListenAddr)
	}
	return args
}

// ServiceSpecPath returns the user-level unit/plist path for Linux or macOS.
// Returns an empty string on Windows where Task Scheduler owns the definition.
func ServiceSpecPath(goos string, cfg ServiceConfig) (string, error) {
	n, err := normalizeServiceConfig(cfg, goos)
	if err != nil {
		return "", err
	}
	switch goos {
	case "linux":
		base := n.ConfigHome
		if base == "" {
			if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
				base = xdg
			} else if n.HomeDir != "" {
				base = filepath.Join(n.HomeDir, ".config")
			}
		}
		if base == "" {
			return "", errors.New("agent: unable to determine XDG_CONFIG_HOME or home directory")
		}
		return filepath.ToSlash(base) + "/systemd/user/" + n.ServiceName + ".service", nil
	case "darwin":
		if n.HomeDir == "" {
			return "", errors.New("agent: unable to determine home directory for LaunchAgents")
		}
		return filepath.ToSlash(n.HomeDir) + "/Library/LaunchAgents/com.dervgen." + n.ServiceName + ".plist", nil
	case "windows":
		return "", nil
	default:
		return "", fmt.Errorf("agent: unsupported OS %q for user service management", goos)
	}
}

func systemdEscapeArg(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		`%`, `%%`,
		`$`, `$$`,
	)
	escaped := r.Replace(s)
	return `"` + escaped + `"`
}

// RenderSystemdUserUnit generates a hardened systemd --user unit file for graft-agent daemon.
func RenderSystemdUserUnit(cfg ServiceConfig) (string, error) {
	n, err := normalizeServiceConfig(cfg, "linux")
	if err != nil {
		return "", err
	}
	parts := append([]string{n.BinaryPath}, daemonServiceArgs(n)...)
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = systemdEscapeArg(p)
	}
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=graft-agent daemon (%s)\n", n.ServiceName)
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	if strings.TrimSpace(n.HomeDir) != "" {
		fmt.Fprintf(&b, "Environment=%s\n", systemdEscapeArg("HOME="+n.HomeDir))
	}
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(quoted, " "))
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5s\n\n")
	// Note: omit NoNewPrivileges=true (breaks setuid bwrap on hosts without unprivileged
	// user namespaces) and PrivateTmp=true (hides /tmp workspaces and sockets from agent tools).
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String(), nil
}

// RenderLaunchAgentPlist generates a macOS LaunchAgent property list for graft-agent daemon.
func RenderLaunchAgentPlist(cfg ServiceConfig) (string, error) {
	n, err := normalizeServiceConfig(cfg, "darwin")
	if err != nil {
		return "", err
	}
	label := "com.dervgen." + n.ServiceName
	args := append([]string{n.BinaryPath}, daemonServiceArgs(n)...)
	stdoutPath := filepath.ToSlash(n.LogsDir) + "/daemon.out.log"
	stderrPath := filepath.ToSlash(n.LogsDir) + "/daemon.err.log"

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	b.WriteString("<dict>\n")
	b.WriteString("  <key>Label</key>\n")
	fmt.Fprintf(&b, "  <string>%s</string>\n", html.EscapeString(label))
	b.WriteString("  <key>ProgramArguments</key>\n")
	b.WriteString("  <array>\n")
	for _, a := range args {
		fmt.Fprintf(&b, "    <string>%s</string>\n", html.EscapeString(a))
	}
	b.WriteString("  </array>\n")
	b.WriteString("  <key>RunAtLoad</key>\n  <true/>\n")
	b.WriteString("  <key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n")
	b.WriteString("  <key>ProcessType</key>\n  <string>Background</string>\n")
	b.WriteString("  <key>StandardOutPath</key>\n")
	fmt.Fprintf(&b, "  <string>%s</string>\n", html.EscapeString(stdoutPath))
	b.WriteString("  <key>StandardErrorPath</key>\n")
	fmt.Fprintf(&b, "  <string>%s</string>\n", html.EscapeString(stderrPath))
	b.WriteString("</dict>\n")
	b.WriteString("</plist>\n")
	return b.String(), nil
}

func windowsQuoteArg(s string) (string, error) {
	if strings.ContainsAny(s, "\"%\x00\r\n") {
		return "", fmt.Errorf("agent: windows service argument %q contains disallowed quote, percent, or control character", s)
	}
	if strings.ContainsAny(s, " \t") {
		return `"` + s + `"`, nil
	}
	return s, nil
}

// BuildSchtasksArgs returns the exact schtasks.exe argument slice for Windows Scheduled Task management.
func BuildSchtasksArgs(action string, cfg ServiceConfig) ([]string, error) {
	n, err := normalizeServiceConfig(cfg, "windows")
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "install":
		rawArgs := append([]string{n.BinaryPath}, daemonServiceArgs(n)...)
		quoted := make([]string, len(rawArgs))
		for i, a := range rawArgs {
			q, qErr := windowsQuoteArg(a)
			if qErr != nil {
				return nil, qErr
			}
			quoted[i] = q
		}
		tr := strings.Join(quoted, " ")
		if len(tr) > 260 {
			return nil, fmt.Errorf("agent: Windows schtasks /TR command exceeds 260 characters (%d); use shorter paths", len(tr))
		}
		return []string{"/Create", "/F", "/TN", n.ServiceName, "/SC", "ONLOGON", "/RL", "LIMITED", "/TR", tr}, nil
	case "uninstall":
		return []string{"/Delete", "/F", "/TN", n.ServiceName}, nil
	case "start":
		return []string{"/Run", "/TN", n.ServiceName}, nil
	case "stop":
		return []string{"/End", "/TN", n.ServiceName}, nil
	case "status":
		return []string{"/Query", "/TN", n.ServiceName, "/FO", "CSV", "/NH"}, nil
	default:
		return nil, fmt.Errorf("agent: unsupported service action %q", action)
	}
}

// RenderSpec renders the platform service definition text (for --print-only or diagnostics).
func RenderSpec(goos string, cfg ServiceConfig) (string, error) {
	switch goos {
	case "linux":
		return RenderSystemdUserUnit(cfg)
	case "darwin":
		return RenderLaunchAgentPlist(cfg)
	case "windows":
		args, err := BuildSchtasksArgs("install", cfg)
		if err != nil {
			return "", err
		}
		return "schtasks " + strings.Join(args, " ") + "\n", nil
	default:
		return "", fmt.Errorf("agent: unsupported OS %q for user service management", goos)
	}
}

// Install writes the OS user-service spec (when applicable) and registers/starts it.
func (m *ServiceManager) Install(ctx context.Context, cfg ServiceConfig, startNow bool) (ServiceStatus, error) {
	goos := m.goos()
	n, err := normalizeServiceConfig(cfg, goos)
	if err != nil {
		return ServiceStatus{}, err
	}
	specPath, err := ServiceSpecPath(goos, n)
	if err != nil {
		return ServiceStatus{}, err
	}
	switch goos {
	case "linux":
		unit, err := RenderSystemdUserUnit(n)
		if err != nil {
			return ServiceStatus{}, err
		}
		if err := atomicfile.WriteFile0600(specPath, []byte(unit)); err != nil {
			return ServiceStatus{}, err
		}
		if _, err := m.run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
			return ServiceStatus{}, fmt.Errorf("systemctl --user daemon-reload: %w", err)
		}
		enableArgs := []string{"--user", "enable"}
		if startNow {
			enableArgs = append(enableArgs, "--now")
		}
		enableArgs = append(enableArgs, n.ServiceName+".service")
		out, err := m.run(ctx, "systemctl", enableArgs...)
		if err != nil {
			return ServiceStatus{}, fmt.Errorf("systemctl %s: %w (%s)", strings.Join(enableArgs, " "), err, out)
		}
		return ServiceStatus{Platform: goos, ServiceName: n.ServiceName, SpecPath: specPath, Installed: true, Running: startNow, Detail: out}, nil
	case "darwin":
		plist, err := RenderLaunchAgentPlist(n)
		if err != nil {
			return ServiceStatus{}, err
		}
		if err := os.MkdirAll(n.LogsDir, 0o700); err != nil {
			return ServiceStatus{}, err
		}
		if err := atomicfile.WriteFile0600(specPath, []byte(plist)); err != nil {
			return ServiceStatus{}, err
		}
		domain := "gui/" + strconv.Itoa(m.uid())
		if startNow {
			_, _ = m.run(ctx, "launchctl", "bootout", domain, specPath)
			out, err := m.run(ctx, "launchctl", "bootstrap", domain, specPath)
			if err != nil {
				return ServiceStatus{}, fmt.Errorf("launchctl bootstrap: %w (%s)", err, out)
			}
		}
		return ServiceStatus{Platform: goos, ServiceName: n.ServiceName, SpecPath: specPath, Installed: true, Running: startNow}, nil
	case "windows":
		args, err := BuildSchtasksArgs("install", n)
		if err != nil {
			return ServiceStatus{}, err
		}
		out, err := m.run(ctx, "schtasks", args...)
		if err != nil {
			return ServiceStatus{}, fmt.Errorf("schtasks /Create: %w (%s)", err, out)
		}
		if startNow {
			runArgs, err := BuildSchtasksArgs("start", n)
			if err != nil {
				return ServiceStatus{}, err
			}
			if runOut, rErr := m.run(ctx, "schtasks", runArgs...); rErr != nil {
				return ServiceStatus{}, fmt.Errorf("schtasks /Run: %w (%s)", rErr, runOut)
			}
		}
		return ServiceStatus{Platform: goos, ServiceName: n.ServiceName, Installed: true, Running: startNow, Detail: out}, nil
	default:
		return ServiceStatus{}, fmt.Errorf("agent: unsupported OS %q", goos)
	}
}

// Uninstall removes the OS user-service registration and unit/plist file.
func (m *ServiceManager) Uninstall(ctx context.Context, cfg ServiceConfig) error {
	goos := m.goos()
	n, err := normalizeServiceConfig(cfg, goos)
	if err != nil {
		return err
	}
	specPath, err := ServiceSpecPath(goos, n)
	if err != nil {
		return err
	}
	switch goos {
	case "linux":
		_, _ = m.run(ctx, "systemctl", "--user", "disable", "--now", n.ServiceName+".service")
		if err := os.Remove(specPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_, _ = m.run(ctx, "systemctl", "--user", "daemon-reload")
		return nil
	case "darwin":
		domain := "gui/" + strconv.Itoa(m.uid())
		_, _ = m.run(ctx, "launchctl", "bootout", domain, specPath)
		if err := os.Remove(specPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	case "windows":
		args, err := BuildSchtasksArgs("uninstall", n)
		if err != nil {
			return err
		}
		out, err := m.run(ctx, "schtasks", args...)
		if err != nil {
			return fmt.Errorf("schtasks /Delete: %w (%s)", err, out)
		}
		return nil
	default:
		return fmt.Errorf("agent: unsupported OS %q", goos)
	}
}

// Start starts the installed OS user service.
func (m *ServiceManager) Start(ctx context.Context, cfg ServiceConfig) error {
	goos := m.goos()
	n, err := normalizeServiceConfig(cfg, goos)
	if err != nil {
		return err
	}
	specPath, err := ServiceSpecPath(goos, n)
	if err != nil {
		return err
	}
	switch goos {
	case "linux":
		out, err := m.run(ctx, "systemctl", "--user", "start", n.ServiceName+".service")
		if err != nil {
			return fmt.Errorf("systemctl start: %w (%s)", err, out)
		}
		return nil
	case "darwin":
		domain := "gui/" + strconv.Itoa(m.uid())
		out, err := m.run(ctx, "launchctl", "bootstrap", domain, specPath)
		if err != nil {
			// Fallback to kickstart if already bootstrapped.
			if kOut, kErr := m.run(ctx, "launchctl", "kickstart", "-k", domain+"/com.dervgen."+n.ServiceName); kErr != nil {
				return fmt.Errorf("launchctl start: %w (%s; %s)", err, out, kOut)
			}
		}
		return nil
	case "windows":
		args, err := BuildSchtasksArgs("start", n)
		if err != nil {
			return err
		}
		out, err := m.run(ctx, "schtasks", args...)
		if err != nil {
			return fmt.Errorf("schtasks /Run: %w (%s)", err, out)
		}
		return nil
	default:
		return fmt.Errorf("agent: unsupported OS %q", goos)
	}
}

// Stop stops the running OS user service.
func (m *ServiceManager) Stop(ctx context.Context, cfg ServiceConfig) error {
	goos := m.goos()
	n, err := normalizeServiceConfig(cfg, goos)
	if err != nil {
		return err
	}
	specPath, err := ServiceSpecPath(goos, n)
	if err != nil {
		return err
	}
	switch goos {
	case "linux":
		out, err := m.run(ctx, "systemctl", "--user", "stop", n.ServiceName+".service")
		if err != nil {
			return fmt.Errorf("systemctl stop: %w (%s)", err, out)
		}
		return nil
	case "darwin":
		domain := "gui/" + strconv.Itoa(m.uid())
		out, err := m.run(ctx, "launchctl", "bootout", domain, specPath)
		if err != nil {
			return fmt.Errorf("launchctl bootout: %w (%s)", err, out)
		}
		return nil
	case "windows":
		args, err := BuildSchtasksArgs("stop", n)
		if err != nil {
			return err
		}
		out, err := m.run(ctx, "schtasks", args...)
		if err != nil {
			return fmt.Errorf("schtasks /End: %w (%s)", err, out)
		}
		return nil
	default:
		return fmt.Errorf("agent: unsupported OS %q", goos)
	}
}

// Status queries installation and active state for the OS user service.
func (m *ServiceManager) Status(ctx context.Context, cfg ServiceConfig) (ServiceStatus, error) {
	goos := m.goos()
	n, err := normalizeServiceConfig(cfg, goos)
	if err != nil {
		return ServiceStatus{}, err
	}
	specPath, err := ServiceSpecPath(goos, n)
	if err != nil {
		return ServiceStatus{}, err
	}
	st := ServiceStatus{Platform: goos, ServiceName: n.ServiceName, SpecPath: specPath}
	switch goos {
	case "linux":
		if _, statErr := os.Stat(specPath); statErr == nil {
			st.Installed = true
		}
		out, err := m.run(ctx, "systemctl", "--user", "is-active", n.ServiceName+".service")
		st.Detail = out
		st.Running = err == nil && strings.TrimSpace(out) == "active"
		return st, nil
	case "darwin":
		if _, statErr := os.Stat(specPath); statErr == nil {
			st.Installed = true
		}
		domain := "gui/" + strconv.Itoa(m.uid()) + "/com.dervgen." + n.ServiceName
		out, err := m.run(ctx, "launchctl", "print", domain)
		st.Detail = out
		st.Running = err == nil && strings.Contains(out, "state = running")
		return st, nil
	case "windows":
		args, err := BuildSchtasksArgs("status", n)
		if err != nil {
			return st, err
		}
		out, qErr := m.run(ctx, "schtasks", args...)
		st.Detail = out
		if qErr == nil {
			st.Installed = true
			lower := strings.ToLower(out)
			// Match English and common localized task states (e.g. zh-CN "正在运行").
			st.Running = strings.Contains(lower, "running") || strings.Contains(out, "正在运行")
		}
		return st, nil
	default:
		return st, fmt.Errorf("agent: unsupported OS %q", goos)
	}
}

// DisableAutoStart removes OS login/boot auto-start registration without stopping a running daemon.
func (m *ServiceManager) DisableAutoStart(ctx context.Context, cfg ServiceConfig) error {
	goos := m.goos()
	n, err := normalizeServiceConfig(cfg, goos)
	if err != nil {
		return err
	}
	specPath, err := ServiceSpecPath(goos, n)
	if err != nil {
		return err
	}
	switch goos {
	case "linux":
		if _, dErr := m.run(ctx, "systemctl", "--user", "disable", n.ServiceName+".service"); dErr != nil {
			slog.Warn("agent: systemctl --user disable failed; cleaning unit and wants symlink directly", "service", n.ServiceName, "error", dErr)
		}
		if err := os.Remove(specPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		wantsLink := filepath.Join(filepath.Dir(specPath), "default.target.wants", n.ServiceName+".service")
		if fi, lErr := os.Lstat(wantsLink); lErr == nil && fi.Mode()&os.ModeSymlink != 0 {
			if rErr := os.Remove(wantsLink); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
				return rErr
			}
		}
		_, _ = m.run(ctx, "systemctl", "--user", "daemon-reload")
		return nil
	case "darwin":
		// Intentionally omit `launchctl bootout` so disabling auto-start does not kill the active daemon.
		// If this daemon was started by launchd with KeepAlive.SuccessfulExit=false, a non-zero exit
		// before logout/reboot may still trigger respawn until the session ends.
		if err := os.Remove(specPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	case "windows":
		args, err := BuildSchtasksArgs("uninstall", n)
		if err != nil {
			return err
		}
		out, err := m.run(ctx, "schtasks", args...)
		if err != nil {
			return fmt.Errorf("schtasks /Delete: %w (%s)", err, out)
		}
		return nil
	default:
		return fmt.Errorf("agent: unsupported OS %q", goos)
	}
}

func parseSystemdQuotedTokens(line string) []string {
	var tokens []string
	i := 0
	for i < len(line) {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		var b strings.Builder
		if line[i] == '"' {
			i++
			for i < len(line) && line[i] != '"' {
				if line[i] == '\\' && i+1 < len(line) {
					i++
					b.WriteByte(line[i])
					i++
					continue
				}
				if line[i] == '%' && i+1 < len(line) && line[i+1] == '%' {
					b.WriteByte('%')
					i += 2
					continue
				}
				if line[i] == '$' && i+1 < len(line) && line[i+1] == '$' {
					b.WriteByte('$')
					i += 2
					continue
				}
				b.WriteByte(line[i])
				i++
			}
			if i < len(line) && line[i] == '"' {
				i++
			}
		} else {
			for i < len(line) && line[i] != ' ' && line[i] != '\t' {
				b.WriteByte(line[i])
				i++
			}
		}
		tokens = append(tokens, b.String())
	}
	return tokens
}

func extractFlagPair(args []string) (socketPath, listenAddr string) {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--socket" && i+1 < len(args):
			socketPath = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--socket="):
			socketPath = strings.TrimPrefix(args[i], "--socket=")
		case args[i] == "--listen" && i+1 < len(args):
			listenAddr = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--listen="):
			listenAddr = strings.TrimPrefix(args[i], "--listen=")
		}
	}
	return socketPath, listenAddr
}

func extractServiceArgs(goos, specPath string) (socketPath, listenAddr string) {
	raw, err := atomicfile.ReadFileNoFollow(specPath, 64*1024)
	if err != nil {
		return "", ""
	}
	switch goos {
	case "linux":
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if val, ok := strings.CutPrefix(trimmed, "ExecStart="); ok {
				return extractFlagPair(parseSystemdQuotedTokens(val))
			}
		}
	case "darwin":
		dec := xml.NewDecoder(strings.NewReader(string(raw)))
		var (
			inKey    bool
			lastKey  string
			inProgAr bool
			inStr    bool
			curText  strings.Builder
			args     []string
		)
		for {
			tok, tErr := dec.Token()
			if tErr != nil {
				break
			}
			switch el := tok.(type) {
			case xml.StartElement:
				switch el.Name.Local {
				case "key":
					inKey = true
					curText.Reset()
				case "array":
					if lastKey == "ProgramArguments" {
						inProgAr = true
					}
				case "string":
					if inProgAr {
						inStr = true
						curText.Reset()
					}
				}
			case xml.CharData:
				if inKey || inStr {
					curText.Write(el)
				}
			case xml.EndElement:
				switch el.Name.Local {
				case "key":
					if inKey {
						lastKey = strings.TrimSpace(curText.String())
						inKey = false
					}
				case "string":
					if inStr {
						args = append(args, curText.String())
						inStr = false
					}
				case "array":
					if inProgAr {
						return extractFlagPair(args)
					}
				}
			}
		}
	}
	return "", ""
}

var (
	winTaskCmdRe  = regexp.MustCompile(`(?is)<Command>(.*?)</Command>`)
	winTaskArgsRe = regexp.MustCompile(`(?is)<Arguments>(.*?)</Arguments>`)
)

func decodeWindowsXMLOutput(raw string) string {
	b := []byte(raw)
	if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
		return decodeUTF16Bytes(b[2:], binary.LittleEndian)
	}
	if len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff {
		return decodeUTF16Bytes(b[2:], binary.BigEndian)
	}
	if strings.ContainsRune(raw, '\x00') && len(b)%2 == 0 {
		// Heuristic for BOM-less UTF-16LE XML (e.g. "<\x00?\x00x\x00m\x00l\x00").
		if len(b) >= 4 && b[1] == 0 && b[3] == 0 {
			return decodeUTF16Bytes(b, binary.LittleEndian)
		}
		if len(b) >= 4 && b[0] == 0 && b[2] == 0 {
			return decodeUTF16Bytes(b, binary.BigEndian)
		}
	}
	return raw
}

func decodeUTF16Bytes(b []byte, bo binary.ByteOrder) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = bo.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u16))
}

func windowsTaskMatches(xmlOut string, wantTR string) bool {
	xmlOut = decodeWindowsXMLOutput(xmlOut)
	cmdMatch := winTaskCmdRe.FindStringSubmatch(xmlOut)
	if len(cmdMatch) < 2 {
		return false
	}
	cmd := strings.TrimSpace(html.UnescapeString(cmdMatch[1]))
	if cmd == "" {
		return false
	}
	args := ""
	if argMatch := winTaskArgsRe.FindStringSubmatch(xmlOut); len(argMatch) >= 2 {
		args = strings.TrimSpace(html.UnescapeString(argMatch[1]))
	}
	normCmd := cmd
	if !strings.HasPrefix(normCmd, `"`) && strings.ContainsAny(normCmd, " \t") {
		normCmd = `"` + normCmd + `"`
	}
	got := normCmd
	if args != "" {
		got += " " + args
	}
	return strings.EqualFold(strings.TrimSpace(got), strings.TrimSpace(wantTR))
}

// ReconcileAutoStart aligns OS login/boot registration with enabled without starting or stopping
// the current daemon process. When enabled=true and an existing unit/plist/task already matches
// (preserving any custom --socket/--listen flags omitted by the caller), it skips rewriting.
func ReconcileAutoStart(ctx context.Context, mgr *ServiceManager, cfg ServiceConfig, enabled bool) (ServiceStatus, error) {
	if mgr == nil {
		mgr = &ServiceManager{UID: os.Getuid()}
	}
	goos := mgr.goos()
	n, err := normalizeServiceConfig(cfg, goos)
	if err != nil {
		return ServiceStatus{}, err
	}
	st, err := mgr.Status(ctx, n)
	if err != nil {
		return ServiceStatus{}, err
	}
	if enabled {
		if st.Installed && st.SpecPath != "" {
			if cfg.SocketPath == "" || cfg.ListenAddr == "" {
				prevSock, prevListen := extractServiceArgs(goos, st.SpecPath)
				cand := n
				if cfg.SocketPath == "" && prevSock != "" {
					cand.SocketPath = prevSock
				}
				if cfg.ListenAddr == "" && prevListen != "" {
					cand.ListenAddr = prevListen
				}
				if validCand, cErr := normalizeServiceConfig(cand, goos); cErr == nil {
					n = validCand
				}
			}
			if want, rErr := RenderSpec(goos, n); rErr == nil {
				if have, fErr := atomicfile.ReadFileNoFollow(st.SpecPath, 64*1024); fErr == nil && string(have) == want {
					return st, nil
				}
			}
		} else if goos == "windows" && st.Installed {
			if installArgs, bErr := BuildSchtasksArgs("install", n); bErr == nil && len(installArgs) > 0 {
				wantTR := installArgs[len(installArgs)-1]
				if xmlOut, qErr := mgr.run(ctx, "schtasks", "/Query", "/TN", n.ServiceName, "/XML"); qErr == nil && windowsTaskMatches(xmlOut, wantTR) {
					return st, nil
				}
			}
		}
		return mgr.Install(ctx, n, false)
	}
	if !st.Installed {
		return st, nil
	}
	if err := mgr.DisableAutoStart(ctx, n); err != nil {
		return ServiceStatus{}, err
	}
	st.Installed = false
	return st, nil
}
