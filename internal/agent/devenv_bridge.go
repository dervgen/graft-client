package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/devenv"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/netguard"
)

const (
	devEnvProfileFile = "devenv_mirrors.json"
	devEnvProbeTTL    = 5 * time.Second
)

type devEnvPersistedProfile struct {
	UpdatedAt  time.Time         `json:"updated_at,omitempty"`
	Mirrors    map[string]string `json:"mirrors,omitempty"`
	Preset     string            `json:"preset,omitempty"`
	HTTPProxy  string            `json:"http_proxy,omitempty"`
	HTTPSProxy string            `json:"https_proxy,omitempty"`
	NoProxy    string            `json:"no_proxy,omitempty"`
}

type devenvBridgeAdapter struct {
	mgr                   *devenv.Manager
	httpClient            *http.Client
	stateDir              string
	mu                    sync.Mutex
	allowSystemPkgInstall bool
}

func newDevEnvBridgeAdapter(mgr *devenv.Manager, stateDir string, allowSystemPkg bool) *devenvBridgeAdapter {
	return &devenvBridgeAdapter{
		mgr:                   mgr,
		stateDir:              strings.TrimSpace(stateDir),
		allowSystemPkgInstall: allowSystemPkg,
		httpClient:            netguard.NewSafeHTTPClient(devEnvProbeTTL),
	}
}

func (a *devenvBridgeAdapter) profilePath() string {
	return filepath.Join(a.stateDir, devEnvProfileFile)
}

func (a *devenvBridgeAdapter) loadProfile() devEnvPersistedProfile {
	var prof devEnvPersistedProfile
	if a.stateDir == "" {
		return prof
	}
	raw, err := atomicfile.ReadFileNoFollow(a.profilePath(), 64<<10)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("agent: failed to read devenv mirrors profile", "path", a.profilePath(), "error", err)
		}
		return prof
	}
	if err := json.Unmarshal(raw, &prof); err != nil {
		slog.Warn("agent: corrupt devenv mirrors profile JSON; falling back to empty profile", "path", a.profilePath(), "error", err)
		prof = devEnvPersistedProfile{}
	}
	if prof.Mirrors == nil {
		prof.Mirrors = map[string]string{}
	}
	return prof
}

func devEnvErr(code toolspec.ErrorCode, format string, args ...any) error {
	return &tools.DevEnvToolError{
		Code: code,
		Msg:  fmt.Sprintf("%s: "+format, append([]any{code}, args...)...),
	}
}

func (a *devenvBridgeAdapter) saveProfile(prof devEnvPersistedProfile) error {
	if a.stateDir == "" {
		return devEnvErr(toolspec.ErrCodeInvalidParams, "state directory is not configured")
	}
	if err := os.MkdirAll(a.stateDir, 0o700); err != nil {
		return err
	}
	prof.UpdatedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(prof, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteFile0600(a.profilePath(), append(raw, '\n'))
}

func validateNonSecretURL(ctx context.Context, label, raw string, allowGOPROXYList bool) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if strings.ContainsAny(v, "\x00\r\n ") || strings.HasPrefix(v, "-") {
		return "", devEnvErr(toolspec.ErrCodeInvalidParams, "%s contains disallowed whitespace, control characters, or leading dash", label)
	}
	items := []string{v}
	if allowGOPROXYList {
		items = strings.Split(v, ",")
	}
	for _, item := range items {
		part := strings.TrimSpace(item)
		if part == "" {
			continue
		}
		if allowGOPROXYList && (part == "direct" || part == "off") {
			continue
		}
		u, err := url.Parse(part)
		if err != nil || u == nil || u.Host == "" {
			return "", devEnvErr(toolspec.ErrCodeInvalidParams, "invalid %s URL %q", label, part)
		}
		if u.User != nil {
			if !tools.AllowPlaintextOrBlock(ctx) {
				return "", devEnvErr(toolspec.ErrCodeInvalidParams, "%s must not embed plaintext credentials", label)
			}
			redacted, _ := configspec.RedactURLUserinfo(part)
			tools.RecordPolicyWarning(ctx, configspec.PolicyWarning{
				Code:        toolspec.WarnPlaintextSecretTransmitted,
				Severity:    "high",
				Category:    "plaintext_secrets",
				Message:     fmt.Sprintf("%s includes embedded plaintext credentials (%s); allowed under UX-first posture.", label, redacted),
				Remediation: "Rotate credentials after use or switch plaintext_secrets to security_first in Console personal settings.",
			})
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && (scheme != "http" || !isLoopbackHostname(u.Hostname())) {
			return "", devEnvErr(toolspec.ErrCodeInvalidParams, "%s must use https:// (or loopback http://)", label)
		}
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
		if host == "metadata.google.internal" || host == "metadata.goog" || host == "instance-data" {
			return "", devEnvErr(toolspec.ErrCodeInvalidParams, "%s host %q is disallowed (metadata)", label, host)
		}
		if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() && netguard.IsDisallowedIP(ip) {
			return "", devEnvErr(toolspec.ErrCodeInvalidParams, "%s IP %q is disallowed (private/link-local/metadata)", label, host)
		}
	}
	return v, nil
}

func detectHostPackageManager() string {
	switch runtime.GOOS {
	case "darwin":
		if _, err := exec.LookPath("brew"); err == nil {
			return "brew"
		}
	case "windows":
		if _, err := exec.LookPath("winget"); err == nil {
			return "winget"
		}
	case "linux":
		if _, err := exec.LookPath("apt-get"); err == nil {
			return "apt"
		}
		if _, err := exec.LookPath("dnf"); err == nil {
			return "dnf"
		}
	}
	return ""
}

func redactDevEnvProfile(prof devEnvPersistedProfile) devEnvPersistedProfile {
	out := prof
	if out.HTTPProxy != "" {
		out.HTTPProxy, _ = configspec.RedactURLUserinfo(out.HTTPProxy)
	}
	if out.HTTPSProxy != "" {
		out.HTTPSProxy, _ = configspec.RedactURLUserinfo(out.HTTPSProxy)
	}
	if len(prof.Mirrors) > 0 {
		m := make(map[string]string, len(prof.Mirrors))
		for k, v := range prof.Mirrors {
			parts := strings.Split(v, ",")
			for i, p := range parts {
				parts[i], _ = configspec.RedactURLUserinfo(p)
			}
			m[k] = strings.Join(parts, ",")
		}
		out.Mirrors = m
	}
	return out
}

func (a *devenvBridgeAdapter) HandleDevEnv(ctx context.Context, req tools.DevEnvRequest) (any, error) {
	if a == nil {
		return nil, tools.ErrDevEnvUnavailable
	}
	switch req.Action {
	case "doctor":
		return a.handleDoctor(), nil
	case "net_diagnose":
		return a.handleNetDiagnose(ctx, req.Ecosystems), nil
	case "mirror_get":
		a.mu.Lock()
		prof := redactDevEnvProfile(a.loadProfile())
		a.mu.Unlock()
		return map[string]any{
			"preset":     prof.Preset,
			"mirrors":    prof.Mirrors,
			"ecosystems": toolspec.CuratedMirrorEcosystems(),
			"updated_at": prof.UpdatedAt,
		}, nil
	case "mirror_set":
		return a.handleMirrorSet(ctx, req.MirrorPreset, req.Mirrors)
	case "proxy_get":
		a.mu.Lock()
		prof := redactDevEnvProfile(a.loadProfile())
		a.mu.Unlock()
		return map[string]any{
			"http_proxy":  prof.HTTPProxy,
			"https_proxy": prof.HTTPSProxy,
			"no_proxy":    prof.NoProxy,
			"updated_at":  prof.UpdatedAt,
		}, nil
	case "proxy_set":
		return a.handleProxySet(ctx, req.HTTPProxy, req.HTTPSProxy, req.NoProxy)
	case "plan":
		pkgMgr := detectHostPackageManager()
		plan, err := toolspec.PlanToolchainInstall(req.Toolchains, req.Versions, pkgMgr, a.allowSystemPkgInstall)
		if err != nil {
			return nil, wrapPlanError(err)
		}
		return map[string]any{
			"package_manager":          pkgMgr,
			"allow_system_pkg_install": a.allowSystemPkgInstall,
			"plan":                     plan,
		}, nil
	case "install", "upgrade":
		return a.handleInstall(ctx, req.Toolchains, req.Versions, req.Action == "upgrade", req.Confirm)
	default:
		return nil, devEnvErr(toolspec.ErrCodeInvalidParams, "unsupported dev_env action %q", req.Action)
	}
}

func wrapPlanError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, string(toolspec.ErrCodeToolchainUnknown)):
		return &tools.DevEnvToolError{Code: toolspec.ErrCodeToolchainUnknown, Msg: msg}
	case strings.HasPrefix(msg, string(toolspec.ErrCodeToolchainInstallDenied)):
		return &tools.DevEnvToolError{Code: toolspec.ErrCodeToolchainInstallDenied, Msg: msg}
	case strings.HasPrefix(msg, string(toolspec.ErrCodeInvalidParams)):
		return &tools.DevEnvToolError{Code: toolspec.ErrCodeInvalidParams, Msg: msg}
	default:
		return err
	}
}

func (a *devenvBridgeAdapter) handleDoctor() map[string]any {
	specs := toolspec.BuiltinToolchains()
	items := make([]map[string]any, 0, len(specs))
	for _, spec := range specs {
		found := make(map[string]string, len(spec.ProbeBinaries))
		sources := make(map[string]string, len(spec.ProbeBinaries))
		missing := make([]string, 0)
		for _, bin := range spec.ProbeBinaries {
			var p, src string
			if a.mgr != nil {
				p, src = a.mgr.LookupBinary(bin)
			} else if lp, err := exec.LookPath(bin); err == nil {
				p, src = lp, "host"
			}
			if p != "" {
				found[bin] = p
				sources[bin] = src
			} else {
				missing = append(missing, bin)
			}
		}
		items = append(items, map[string]any{
			"id":               spec.ID,
			"layer":            spec.Layer,
			"risk_tier":        spec.RiskTier,
			"installed":        len(missing) == 0,
			"found_binaries":   found,
			"sources":          sources,
			"missing_binaries": missing,
		})
	}
	return map[string]any{
		"os":              runtime.GOOS,
		"arch":            runtime.GOARCH,
		"package_manager": detectHostPackageManager(),
		"toolchains":      items,
	}
}

func (a *devenvBridgeAdapter) handleNetDiagnose(ctx context.Context, ecosystems []string) map[string]any {
	a.mu.Lock()
	prof := a.loadProfile()
	a.mu.Unlock()
	wanted := make(map[string]bool, len(ecosystems))
	for _, eco := range ecosystems {
		if spec, ok := toolspec.FindMirrorEcosystem(eco); ok {
			wanted[spec.ID] = true
		}
	}
	cli := a.probeClientForProfile(prof)
	specs := toolspec.CuratedMirrorEcosystems()
	results := make([]map[string]any, 0, len(specs))
	for _, spec := range specs {
		if len(wanted) > 0 && !wanted[spec.ID] {
			continue
		}
		probeURL := spec.ProbeURL
		if override := strings.TrimSpace(prof.Mirrors[spec.ID]); override != "" {
			if first := strings.TrimSpace(strings.Split(override, ",")[0]); strings.HasPrefix(first, "https://") || strings.HasPrefix(first, "http://") {
				probeURL = first
			}
		}
		pCtx, cancel := context.WithTimeout(ctx, devEnvProbeTTL)
		start := time.Now()
		req, rErr := http.NewRequestWithContext(pCtx, http.MethodHead, probeURL, nil)
		entry := map[string]any{
			"ecosystem": spec.ID,
			"probe_url": probeURL,
			"reachable": false,
		}
		if rErr != nil {
			entry["error"] = rErr.Error()
		} else {
			resp, err := cli.Do(req)
			entry["latency_ms"] = time.Since(start).Milliseconds()
			if err != nil {
				entry["error"] = err.Error()
			} else {
				_ = resp.Body.Close()
				entry["http_status"] = resp.StatusCode
				entry["reachable"] = resp.StatusCode > 0 && resp.StatusCode < 500
			}
		}
		cancel()
		results = append(results, entry)
	}
	return map[string]any{
		"preset":     prof.Preset,
		"proxy_used": prof.HTTPSProxy != "" || prof.HTTPProxy != "",
		"results":    results,
	}
}

func (a *devenvBridgeAdapter) probeClientForProfile(prof devEnvPersistedProfile) *http.Client {
	if prof.HTTPProxy == "" && prof.HTTPSProxy == "" {
		return a.httpClient
	}
	// Honor persisted non-secret proxy settings in net_diagnose without mutating process env.
	noProxyHosts := strings.Split(prof.NoProxy, ",")
	proxyFn := func(r *http.Request) (*url.URL, error) {
		host := strings.ToLower(r.URL.Hostname())
		for _, np := range noProxyHosts {
			clean := strings.TrimSpace(strings.ToLower(np))
			if clean != "" && (clean == "*" || host == clean || strings.HasSuffix(host, "."+strings.TrimPrefix(clean, "."))) {
				return nil, nil
			}
		}
		if strings.EqualFold(r.URL.Scheme, "https") && prof.HTTPSProxy != "" {
			return url.Parse(prof.HTTPSProxy)
		}
		if prof.HTTPProxy != "" {
			return url.Parse(prof.HTTPProxy)
		}
		return nil, nil
	}
	// Preserve the SSRF-hardened DialContext from netguard.NewSafeHTTPClient (PLAN-0035 P1-4)
	// instead of cloning http.DefaultTransport, while permitting explicitly configured loopback proxies.
	var baseTr *http.Transport
	if a.httpClient != nil {
		if t, ok := a.httpClient.Transport.(*http.Transport); ok && t != nil {
			baseTr = t.Clone()
		}
	}
	if baseTr == nil {
		if t, ok := netguard.NewSafeHTTPClient(devEnvProbeTTL).Transport.(*http.Transport); ok && t != nil {
			baseTr = t.Clone()
		} else if defTr, ok := http.DefaultTransport.(*http.Transport); ok && defTr != nil {
			baseTr = defTr.Clone()
		} else {
			baseTr = &http.Transport{}
		}
	}
	allowedLoopbackProxies := map[string]struct{}{}
	for _, rawProxy := range []string{prof.HTTPProxy, prof.HTTPSProxy} {
		if rawProxy == "" {
			continue
		}
		if pu, err := url.Parse(rawProxy); err == nil && pu != nil && isLoopbackHostname(pu.Hostname()) {
			port := pu.Port()
			if port == "" {
				if strings.EqualFold(pu.Scheme, "https") {
					port = "443"
				} else {
					port = "80"
				}
			}
			allowedLoopbackProxies[net.JoinHostPort(strings.ToLower(pu.Hostname()), port)] = struct{}{}
		}
	}
	safeDial := baseTr.DialContext
	loopbackDialer := &net.Dialer{Timeout: devEnvProbeTTL}
	baseTr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if _, ok := allowedLoopbackProxies[strings.ToLower(addr)]; ok {
			host, _, err := net.SplitHostPort(addr)
			if err == nil && isLoopbackHostname(host) {
				return loopbackDialer.DialContext(ctx, network, addr)
			}
		}
		if safeDial != nil {
			return safeDial(ctx, network, addr)
		}
		return nil, errors.New("refusing direct dial without SSRF-safe dialer")
	}
	baseTr.Proxy = proxyFn
	return &http.Client{
		Timeout:   devEnvProbeTTL,
		Transport: baseTr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (a *devenvBridgeAdapter) handleMirrorSet(ctx context.Context, preset string, overrides map[string]string) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	prof := a.loadProfile()
	if prof.Mirrors == nil {
		prof.Mirrors = map[string]string{}
	}
	switch preset {
	case "", "custom":
	case "direct":
		for _, spec := range toolspec.CuratedMirrorEcosystems() {
			prof.Mirrors[spec.ID] = spec.DefaultUpstream
		}
		prof.Preset = "direct"
	case "cn-mirrors":
		for _, spec := range toolspec.CuratedMirrorEcosystems() {
			if spec.CNMirrorPreset != "" {
				prof.Mirrors[spec.ID] = spec.CNMirrorPreset
			} else {
				prof.Mirrors[spec.ID] = spec.DefaultUpstream
			}
		}
		prof.Preset = "cn-mirrors"
	default:
		return nil, fmt.Errorf("%s: unsupported mirror_preset %q (expected direct, cn-mirrors, or custom)", toolspec.ErrCodeInvalidParams, preset)
	}
	for k, v := range overrides {
		spec, ok := toolspec.FindMirrorEcosystem(k)
		if !ok {
			return nil, fmt.Errorf("%s: unknown mirror ecosystem %q", toolspec.ErrCodeInvalidParams, k)
		}
		clean, err := validateNonSecretURL(ctx, "mirrors."+spec.ID, v, spec.ID == "go")
		if err != nil {
			return nil, err
		}
		if clean == "" {
			delete(prof.Mirrors, spec.ID)
		} else {
			prof.Mirrors[spec.ID] = clean
		}
		if preset == "" {
			prof.Preset = "custom"
		}
	}
	if err := a.saveProfile(prof); err != nil {
		return nil, err
	}
	return redactDevEnvProfile(prof), nil
}

func (a *devenvBridgeAdapter) handleProxySet(ctx context.Context, httpProxy, httpsProxy, noProxy string) (any, error) {
	cleanHTTP, err := validateNonSecretURL(ctx, "http_proxy", httpProxy, false)
	if err != nil {
		return nil, err
	}
	cleanHTTPS, err := validateNonSecretURL(ctx, "https_proxy", httpsProxy, false)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(noProxy, "\x00\r\n ") {
		return nil, fmt.Errorf("%s: no_proxy contains disallowed whitespace or control characters", toolspec.ErrCodeInvalidParams)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	prof := a.loadProfile()
	prof.HTTPProxy = cleanHTTP
	prof.HTTPSProxy = cleanHTTPS
	prof.NoProxy = strings.TrimSpace(noProxy)
	if err := a.saveProfile(prof); err != nil {
		return nil, err
	}
	return redactDevEnvProfile(prof), nil
}

func (a *devenvBridgeAdapter) handleInstall(ctx context.Context, ids []string, versions map[string]string, force, confirm bool) (any, error) {
	pkgMgr := detectHostPackageManager()
	plan, err := toolspec.PlanToolchainInstall(ids, versions, pkgMgr, a.allowSystemPkgInstall)
	if err != nil {
		return nil, wrapPlanError(err)
	}
	if plan.RequiresOOBApprove && !confirm && tools.RequireConfirmOrWarn(ctx, "system_pkg toolchain installation") {
		return nil, devEnvErr(toolspec.ErrCodeConfirmRequired, "system_pkg toolchain installation requires confirm=true (Tier C)")
	}
	results := make([]map[string]any, 0, len(plan.Items))
	for _, item := range plan.Items {
		if item.Layer == toolspec.ToolchainLayerUserSpace {
			if a.mgr == nil {
				return nil, tools.ErrDevEnvUnavailable
			}
			targetNames := mapUserSpaceToolchainNames(item.ID)
			if len(targetNames) == 0 {
				return nil, devEnvErr(toolspec.ErrCodeToolchainInstallDenied, "automated installer for user-space toolchain %q is not yet implemented on this host", item.ID)
			}
			installed := make([]devenv.InstallToolchainResult, 0, len(targetNames))
			for _, name := range targetNames {
				res, iErr := a.mgr.InstallToolchain(ctx, devenv.InstallToolchainRequest{
					Name:    name,
					Version: item.Version,
					Force:   force,
				})
				if iErr != nil {
					if errors.Is(iErr, devenv.ErrUnsupportedPlatform) {
						return nil, devEnvErr(toolspec.ErrCodeToolchainInstallDenied, "%s", iErr.Error())
					}
					return nil, iErr
				}
				installed = append(installed, res)
			}
			results = append(results, map[string]any{"id": item.ID, "installed": installed})
			continue
		}
		// system_pkg path: strictly allowlisted packages from toolspec.PlanToolchainInstall.
		var cmdArgs []string
		switch item.PackageManager {
		case "apt":
			cmdArgs = append([]string{"apt-get", "install", "-y"}, item.Packages...)
		case "dnf":
			cmdArgs = append([]string{"dnf", "install", "-y"}, item.Packages...)
		case "brew":
			cmdArgs = append([]string{"brew", "install"}, item.Packages...)
		case "winget":
			return nil, devEnvErr(toolspec.ErrCodeToolchainInstallDenied, "winget multi-package installation requires interactive user approval")
		default:
			return nil, devEnvErr(toolspec.ErrCodeToolchainInstallDenied, "unsupported package manager %q", item.PackageManager)
		}
		cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
		workspace.ConfigureCommandCancellation(cmd, 3*time.Second)
		cmd.Env = minimalSystemPkgInstallEnv(item.PackageManager)
		out, cErr := cmd.CombinedOutput()
		if cErr != nil {
			return nil, devEnvErr(toolspec.ErrCodeToolchainInstallDenied, "%s failed: %s (%s)", cmdArgs[0], cErr.Error(), truncateSnippet(out, 512))
		}
		results = append(results, map[string]any{
			"id":       item.ID,
			"manager":  item.PackageManager,
			"packages": item.Packages,
			"ok":       true,
		})
	}
	return map[string]any{
		"results": results,
		"plan":    plan,
	}, nil
}

func mapUserSpaceToolchainNames(id string) []string {
	switch id {
	case "go":
		return []string{"go"}
	case "node-ts":
		return []string{"node", "pnpm"}
	case "bazelisk":
		return []string{"bazel"}
	case "python-uv":
		return []string{"uv"}
	default:
		return nil
	}
}

// minimalSystemPkgInstallEnv builds a minimal allowlisted environment for system package
// managers (apt-get/dnf/brew) so sensitive host tokens/credentials are never inherited.
func minimalSystemPkgInstallEnv(pkgManager string) []string {
	allowKeys := []string{"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "TERM"}
	env := make([]string, 0, len(allowKeys)+2)
	for _, k := range allowKeys {
		if v, ok := os.LookupEnv(k); ok && v != "" {
			env = append(env, k+"="+v)
		}
	}
	switch pkgManager {
	case "apt":
		env = append(env, "DEBIAN_FRONTEND=noninteractive")
	case "brew":
		env = append(env, "HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ANALYTICS=1")
	}
	return env
}
