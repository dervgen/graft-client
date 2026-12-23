package agent

import (
	"context"
	"errors"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/dervgen/graft-common/atomicfile"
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
	Installed   bool   `json:"installed"`
	Running     bool   `json:"running"`
	Detail      string `json:"detail,omitempty"`
}

// ServiceManager installs, controls, and queries user-level OS background services.
type ServiceManager struct {
	GOOS string
	UID  int
	Exec func(ctx context.Context, name string, args ...string) (string, error)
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
		if home, err := os.UserHomeDir(); err == nil {
			cfg.HomeDir = home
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
		_, _ = m.run(ctx, "systemctl", "--user", "disable", n.ServiceName+".service")
		if err := os.Remove(specPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_, _ = m.run(ctx, "systemctl", "--user", "daemon-reload")
		return nil
	case "darwin":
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

// ReconcileAutoStart aligns OS login/boot registration with enabled without starting or stopping
// the current daemon process. When enabled=true and the existing unit/plist already matches the
// rendered spec, it returns the current status without rewriting or re-invoking OS tools.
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
			if want, rErr := RenderSpec(goos, n); rErr == nil {
				if have, fErr := os.ReadFile(st.SpecPath); fErr == nil && string(have) == want {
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
