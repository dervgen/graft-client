package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/updater"
)

const (
	updateVerifyWindow          = 5 * time.Minute
	updateStabilityDuration     = 60 * time.Second
	maxVerifyCrashCount         = 3
	stagedConfigValidateTimeout = 10 * time.Second

	// UpdatePhaseIdle indicates no update is currently pending verification.
	UpdatePhaseIdle = "idle"
	// UpdatePhasePendingVerify indicates a newly swapped binary is under health observation.
	UpdatePhasePendingVerify = "pending_verify"
	// UpdatePhaseVerified indicates a post-swap binary passed stability checks.
	UpdatePhaseVerified = "verified"
	// UpdatePhaseRolledBack indicates an unhealthy release was automatically rolled back.
	UpdatePhaseRolledBack = "rolled_back"
	// UpdatePhaseDeferred indicates an update was deferred by rollout, window, disk, or busy guard.
	UpdatePhaseDeferred = "deferred"
	// UpdatePhaseFailed indicates an update attempt failed.
	UpdatePhaseFailed = "failed"
)

// Exported updater variables and type aliases forwarding to zero-dependency github.com/dervgen/solum/updater.
var (
	DefaultUpdatePubKeys     = updater.DefaultUpdatePubKeys
	DefaultUpdateManifestURL = updater.DefaultUpdateManifestURL
	ErrUpdateBusy            = updater.ErrUpdateBusy
)

// AutoUpdateConfig and sibling type aliases forward solum/updater types for internal/agent callers.
type (
	// AutoUpdateConfig aliases updater.AutoUpdateConfig.
	AutoUpdateConfig = updater.AutoUpdateConfig
	// UpdateArtifact aliases updater.UpdateArtifact.
	UpdateArtifact = updater.UpdateArtifact
	// UpdateManifest aliases updater.UpdateManifest.
	UpdateManifest = updater.UpdateManifest
	// ManifestVerifyPolicy aliases updater.ManifestVerifyPolicy.
	ManifestVerifyPolicy = updater.ManifestVerifyPolicy
	// UpdateOptions aliases updater.UpdateOptions.
	UpdateOptions = updater.UpdateOptions
	// UpdateResult aliases updater.UpdateResult.
	UpdateResult = updater.UpdateResult
	// UpdateEnvironment aliases updater.UpdateEnvironment.
	UpdateEnvironment = updater.UpdateEnvironment
	// UpdateState aliases updater.UpdateState.
	UpdateState = updater.UpdateState
	// UpdateStatusSnapshot aliases updater.UpdateStatusSnapshot.
	UpdateStatusSnapshot = updater.UpdateStatusSnapshot
	// UpdateSchedulerConfig aliases updater.UpdateSchedulerConfig.
	UpdateSchedulerConfig = updater.UpdateSchedulerConfig
	// UpdateScheduler aliases updater.UpdateScheduler.
	UpdateScheduler = updater.UpdateScheduler
)

// PackageManagerInfo describes whether a graft-agent binary is managed by an external
// package manager or located in a read-only directory, along with clean upgrade guidance.
type PackageManagerInfo struct {
	Manager        string `json:"manager,omitempty"`
	UpgradeCommand string `json:"upgrade_command,omitempty"`
	Reason         string `json:"reason,omitempty"`
	Managed        bool   `json:"managed"`
	ReadOnlyDir    bool   `json:"read_only_dir,omitempty"`
}

// Function aliases forwarding solum/updater helpers for internal/agent callers.
var (
	ResolveDefaultManifestURL = updater.ResolveDefaultManifestURL
	ParseEd25519PubKeys       = updater.ParseEd25519PubKeys
	ParseEd25519PrivKey       = updater.ParseEd25519PrivKey
	BuildAndSignManifest      = updater.BuildAndSignManifest
	VerifyManifestSignature   = updater.VerifyManifestSignature
	VerifyManifestWithPolicy  = updater.VerifyManifestWithPolicy
	ResolveUpdateTargetPath   = updater.ResolveUpdateTargetPath
	CleanupOldBinary          = updater.CleanupOldBinary
	CleanupOldBinaryIfSafe    = updater.CleanupOldBinaryIfSafe
	InstallStagedBinary       = updater.InstallStagedBinary
	RollbackFromBackup        = updater.RollbackFromBackup
	RestartSelf               = updater.RestartSelf
	WaitForParentPID          = updater.WaitForParentPID
	LoadUpdateState           = updater.LoadUpdateState
	SaveUpdateState           = updater.SaveUpdateState
	EnsureInstallID           = updater.EnsureInstallID
	ShouldPreserveOldBinary   = updater.ShouldPreserveOldBinary
	RolloutBucket             = updater.RolloutBucket
	InMaintenanceWindow       = updater.InMaintenanceWindow
	NewUpdateScheduler        = updater.NewUpdateScheduler
)

// DetectExternalPackageManager inspects targetPath to detect Homebrew, APT/RPM (/usr/bin),
// Nix, Scoop, Winget, or read-only binary directories and returns clean upgrade guidance.
func DetectExternalPackageManager(targetPath string) PackageManagerInfo {
	trimmed := strings.TrimSpace(targetPath)
	if trimmed == "" {
		return PackageManagerInfo{}
	}
	norm := strings.ToLower(filepath.ToSlash(trimmed))
	switch {
	case strings.Contains(norm, "/opt/homebrew/"),
		strings.Contains(norm, "/usr/local/cellar/"),
		strings.Contains(norm, "/cellar/"),
		strings.Contains(norm, "/home/linuxbrew/"):
		return PackageManagerInfo{
			Managed:        true,
			Manager:        "homebrew",
			UpgradeCommand: "brew upgrade graft-agent",
			Reason:         "binary is managed by Homebrew; run `brew upgrade graft-agent`",
		}
	case strings.HasPrefix(norm, "/usr/bin/"),
		strings.HasPrefix(norm, "/usr/sbin/"):
		cmd := detectLinuxSystemPackageUpgradeCmd()
		return PackageManagerInfo{
			Managed:        true,
			Manager:        "system_package",
			UpgradeCommand: cmd,
			Reason:         "binary is managed by a system package manager (APT/RPM); run `" + cmd + "`",
		}
	case strings.Contains(norm, "/nix/store/"):
		return PackageManagerInfo{
			Managed:        true,
			Manager:        "nix",
			UpgradeCommand: "nix profile upgrade graft-agent",
			Reason:         "binary is managed by Nix; run `nix profile upgrade graft-agent`",
		}
	case strings.Contains(norm, "/scoop/apps/"):
		return PackageManagerInfo{
			Managed:        true,
			Manager:        "scoop",
			UpgradeCommand: "scoop update graft-agent",
			Reason:         "binary is managed by Scoop; run `scoop update graft-agent`",
		}
	case strings.Contains(norm, "/microsoft/winget/packages/"):
		return PackageManagerInfo{
			Managed:        true,
			Manager:        "winget",
			UpgradeCommand: "winget upgrade graft-agent",
			Reason:         "binary is managed by Winget; run `winget upgrade graft-agent`",
		}
	case strings.Contains(norm, "/usr/lib/node_modules/"):
		return PackageManagerInfo{
			Managed:        true,
			Manager:        "npm",
			UpgradeCommand: "npm update -g graft-agent",
			Reason:         "binary is managed by npm; run `npm update -g graft-agent`",
		}
	}
	dir := filepath.Dir(trimmed)
	if info, err := os.Stat(dir); err == nil && info.IsDir() && !isUpdaterDirWritable(dir) {
		return PackageManagerInfo{
			ReadOnlyDir:    true,
			Manager:        "readonly",
			UpgradeCommand: "reinstall graft-agent in a user-writable directory or upgrade with elevated permissions",
			Reason:         "binary directory is read-only; reinstall in a user-writable directory or upgrade via your package manager",
		}
	}
	return PackageManagerInfo{}
}

func detectLinuxSystemPackageUpgradeCmd() string {
	if _, err := exec.LookPath("apt-get"); err == nil {
		return "sudo apt-get update && sudo apt-get install --only-upgrade graft-agent"
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		return "sudo dnf upgrade graft-agent"
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		return "sudo dnf upgrade graft-agent"
	}
	return "sudo apt-get update && sudo apt-get install --only-upgrade graft-agent"
}

func isUpdaterDirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".graft-updater-writecheck-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// DetectUpdateEnvironment checks whether targetPath is eligible for unattended replacement,
// augmenting solum/updater with APT/RPM (/usr/bin) detection and clean upgrade guidance.
func DetectUpdateEnvironment(targetPath, currentVersion, commit string, pubKeys []ed25519.PublicKey) UpdateEnvironment {
	env := updater.DetectUpdateEnvironment(targetPath, currentVersion, commit, pubKeys)
	if env.IsDevBuild {
		return env
	}
	pm := DetectExternalPackageManager(targetPath)
	if pm.Managed {
		env.ManagedExternally = true
		env.Reason = pm.Reason
		return env
	}
	if pm.ReadOnlyDir {
		env.ReadOnlyDir = true
		env.Reason = pm.Reason
		return env
	}
	return env
}

// ValidateStagedConfig runs `<stagedBinaryPath> config validate --config <configPath>`
// with a strict 10-second timeout as a pre-replace dry-run check (RFC-0025 §3.2).
func ValidateStagedConfig(ctx context.Context, stagedBinaryPath, configPath string) error {
	if strings.TrimSpace(stagedBinaryPath) == "" {
		return errors.New("updater: staged binary path is empty")
	}
	cfgPath := strings.TrimSpace(configPath)
	if cfgPath == "" {
		return nil
	}
	if _, err := os.Stat(cfgPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("updater: stat config for staged validation: %w", err)
	}
	vCtx, cancel := context.WithTimeout(ctx, stagedConfigValidateTimeout)
	defer cancel()
	cmd := exec.CommandContext(vCtx, stagedBinaryPath, "config", "validate", "--config", cfgPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if len(detail) > 512 {
			detail = detail[:512] + "..."
		}
		if errors.Is(vCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("updater: staged binary config validate timed out after %s", stagedConfigValidateTimeout)
		}
		if detail != "" {
			return fmt.Errorf("updater: staged binary config validate failed: %w (%s)", err, detail)
		}
		return fmt.Errorf("updater: staged binary config validate failed: %w", err)
	}
	return nil
}

func defaultStagedVersionCheck(ctx context.Context, binaryPath, expectedVersion string) error {
	cCtx, cancel := context.WithTimeout(ctx, stagedConfigValidateTimeout)
	defer cancel()
	cmd := exec.CommandContext(cCtx, binaryPath, "version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("staged binary self-check failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return errors.New("staged binary self-check returned empty output")
	}
	if want := strings.TrimPrefix(strings.TrimSpace(expectedVersion), "v"); want != "" {
		matched := false
		for _, tok := range strings.Fields(trimmed) {
			norm := strings.TrimPrefix(strings.Trim(tok, "(),;"), "v")
			if norm == want {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("staged binary version mismatch: got %q, want %q", trimmed, want)
		}
	}
	return nil
}

// RunSelfUpdate verifies a signed update manifest and performs package-manager guidance
// checks plus a mandatory staged `config validate --config <path>` dry-run (10s timeout)
// before replacing the active binary (RFC-0025 §3.2).
func RunSelfUpdate(ctx context.Context, opts UpdateOptions) (UpdateResult, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.AutoUpdateMode))
	if mode == "" {
		mode = "apply"
	}

	if !opts.CheckOnly && mode == "apply" {
		targetPath := strings.TrimSpace(opts.TargetPath)
		if targetPath == "" {
			if resolved, rErr := ResolveUpdateTargetPath(""); rErr == nil {
				targetPath = resolved
			}
		}
		pm := DetectExternalPackageManager(targetPath)
		if pm.Managed || (opts.Unattended && pm.ReadOnlyDir) {
			checkOpts := opts
			checkOpts.CheckOnly = true
			res, err := updater.RunSelfUpdate(ctx, checkOpts)
			if err != nil {
				return res, err
			}
			if !res.UpdateAvailable {
				return res, nil
			}
			if pm.Managed {
				res.Status = "notify_managed_externally"
				res.Message = fmt.Sprintf("update available: %s -> %s (managed by %s; run: %s)", opts.CurrentVersion, res.LatestVersion, pm.Manager, pm.UpgradeCommand)
			} else {
				res.Status = "notify_readonly"
				res.Message = fmt.Sprintf("update available: %s -> %s (%s)", opts.CurrentVersion, res.LatestVersion, pm.UpgradeCommand)
			}
			return res, nil
		}
	}

	effectiveOpts := opts
	if cfgPath := strings.TrimSpace(opts.ConfigPath); cfgPath != "" {
		if _, statErr := os.Stat(cfgPath); statErr == nil {
			baseCheck := opts.SelfCheck
			effectiveOpts.SelfCheck = func(checkCtx context.Context, binaryPath, expectedVersion string) error {
				if baseCheck != nil {
					if err := baseCheck(checkCtx, binaryPath, expectedVersion); err != nil {
						return err
					}
				} else {
					if err := defaultStagedVersionCheck(checkCtx, binaryPath, expectedVersion); err != nil {
						return err
					}
				}
				return ValidateStagedConfig(checkCtx, binaryPath, cfgPath)
			}
		}
	}

	return updater.RunSelfUpdate(ctx, effectiveOpts)
}

func normalizeUpdatePhase(phase, lastStatus string) string {
	p := strings.ToLower(strings.TrimSpace(phase))
	switch p {
	case UpdatePhasePendingVerify, UpdatePhaseVerified, UpdatePhaseRolledBack:
		return p
	}
	ls := strings.ToLower(strings.TrimSpace(lastStatus))
	switch {
	case strings.HasPrefix(ls, "deferred_"):
		return UpdatePhaseDeferred
	case ls == "error":
		return UpdatePhaseFailed
	case p == UpdatePhaseIdle:
		return UpdatePhaseIdle
	default:
		return ""
	}
}

// classifyUpdateErrorCode maps local update error strings or statuses into bounded,
// path-free error codes so raw file paths and logs never leave the developer machine.
func classifyUpdateErrorCode(lastError, lastStatus string) string {
	ls := strings.ToLower(strings.TrimSpace(lastStatus))
	if strings.HasPrefix(ls, "deferred_") || ls == "notify_readonly" || ls == "notify_managed_externally" {
		return ls
	}
	raw := strings.ToLower(strings.TrimSpace(lastError))
	if raw == "" {
		return ""
	}
	switch {
	case strings.Contains(raw, "signature") || strings.Contains(raw, "ed25519") || strings.Contains(raw, "pubkey"):
		return "e_signature_invalid"
	case strings.Contains(raw, "sha256") || strings.Contains(raw, "checksum") || strings.Contains(raw, "digest"):
		return "e_checksum_mismatch"
	case strings.Contains(raw, "timeout") || strings.Contains(raw, "deadline"):
		return "e_update_timeout"
	case strings.Contains(raw, "disk") || strings.Contains(raw, "space"):
		return "e_disk_low"
	case strings.Contains(raw, "rollback") || strings.Contains(raw, "crash"):
		return "e_verify_rollback"
	case strings.Contains(raw, "permission") || strings.Contains(raw, "read-only") || strings.Contains(raw, "readonly"):
		return "e_permission_denied"
	case strings.Contains(raw, "config"):
		return "e_config_invalid"
	case strings.Contains(raw, "download") || strings.Contains(raw, "http") || strings.Contains(raw, "dial") || strings.Contains(raw, "tls"):
		return "e_download_failed"
	default:
		return "e_update_failed"
	}
}

func isRunningVersionStrictlyNewer(runningVer, targetVer string) bool {
	if _, _, ok := parseSemVer(runningVer); !ok {
		return false
	}
	if _, _, ok := parseSemVer(targetVer); !ok {
		return false
	}
	return CompareSemVer(runningVer, targetVer) > 0
}

// ReconcileUpdateStateForRunningVersion clears stale update target metadata when
// the running binary has been manually upgraded strictly above the persisted target
// version (F-10), while preserving InstallID and anti-rollback LastSeq.
func ReconcileUpdateStateForRunningVersion(stateDir, runningVersion string) (bool, error) {
	dir := strings.TrimSpace(stateDir)
	rv := strings.TrimSpace(runningVersion)
	if dir == "" || rv == "" {
		return false, nil
	}
	st, err := LoadUpdateState(dir)
	if err != nil {
		return false, err
	}
	targetVer := strings.TrimSpace(st.ToVersion)
	if targetVer == "" {
		targetVer = strings.TrimSpace(st.LatestVersion)
	}
	if targetVer == "" || !isRunningVersionStrictlyNewer(rv, targetVer) {
		return false, nil
	}
	st.Phase = UpdatePhaseIdle
	st.ToVersion = ""
	st.LatestVersion = ""
	st.LastGoodVersion = rv
	st.LastStatus = ""
	st.LastError = ""
	st.CrashCount = 0
	st.FailedVersions = nil
	st.BackupPath = ""
	st.VerifyDeadline = time.Time{}
	if err := SaveUpdateState(dir, st); err != nil {
		return false, err
	}
	return true, nil
}

// SummarizeUpdateState builds a sanitized, metadata-only protocol.UpdateStatusSummary
// from persistent update_state.json for heartbeat reporting (RFC-0025 §3.1).
// Never includes file paths, raw error logs, or secrets.
func SummarizeUpdateState(st UpdateState) *protocol.UpdateStatusSummary {
	return SummarizeUpdateStateForVersion(st, "")
}

// SummarizeUpdateStateForVersion behaves like SummarizeUpdateState while suppressing
// stale persisted update targets that are strictly older than runningVersion.
func SummarizeUpdateStateForVersion(st UpdateState, runningVersion string) *protocol.UpdateStatusSummary {
	phase := normalizeUpdatePhase(st.Phase, st.LastStatus)
	targetVer := strings.TrimSpace(st.ToVersion)
	if targetVer == "" {
		targetVer = strings.TrimSpace(st.LatestVersion)
	}
	if targetVer != "" && phase != UpdatePhasePendingVerify && isRunningVersionStrictlyNewer(runningVersion, targetVer) {
		return nil
	}
	errCode := classifyUpdateErrorCode(st.LastError, st.LastStatus)
	failedCount := max(len(st.FailedVersions), st.CrashCount)

	if phase == "" && targetVer == "" && errCode == "" && failedCount == 0 {
		return nil
	}
	if phase == UpdatePhaseIdle && targetVer == "" && errCode == "" && failedCount == 0 {
		return nil
	}
	if phase == "" {
		phase = UpdatePhaseIdle
	}
	return protocol.SanitizeUpdateStatusSummary(&protocol.UpdateStatusSummary{
		Phase:         phase,
		TargetVersion: targetVer,
		LastErrorCode: errCode,
		FailedCount:   failedCount,
	})
}

func loadUpdateStatusSummary(stateDir, dataDir, runningVersion string) *protocol.UpdateStatusSummary {
	dir := strings.TrimSpace(stateDir)
	if dir == "" && strings.TrimSpace(dataDir) != "" {
		dir = filepath.Join(strings.TrimSpace(dataDir), "state")
	}
	if dir == "" {
		return nil
	}
	st, err := LoadUpdateState(dir)
	if err != nil {
		return nil
	}
	return SummarizeUpdateStateForVersion(st, runningVersion)
}

func validateUpdateURL(raw string, allowLoopbackHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("updater: empty URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("updater: invalid URL %q", raw)
	}
	if u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("updater: URL must not contain userinfo or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return u.String(), nil
	}
	if allowLoopbackHTTP && scheme == "http" && isLoopbackHost(u.Hostname()) {
		return u.String(), nil
	}
	return "", fmt.Errorf("updater: URL %q must use https://", raw)
}

func parseMaintenanceWindow(raw string) (startMin, endMin int, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, 0, nil
	}
	parts := strings.Split(trimmed, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid maintenance window %q (expected HH:MM-HH:MM)", raw)
	}
	parseClock := func(s string) (int, error) {
		hhmm := strings.Split(strings.TrimSpace(s), ":")
		if len(hhmm) != 2 || len(hhmm[0]) != 2 || len(hhmm[1]) != 2 {
			return 0, fmt.Errorf("invalid clock %q", s)
		}
		h, hErr := strconv.Atoi(hhmm[0])
		m, mErr := strconv.Atoi(hhmm[1])
		if hErr != nil || mErr != nil || h < 0 || h > 23 || m < 0 || m > 59 {
			return 0, fmt.Errorf("invalid clock %q", s)
		}
		return h*60 + m, nil
	}
	sMin, sErr := parseClock(parts[0])
	if sErr != nil {
		return 0, 0, sErr
	}
	eMin, eErr := parseClock(parts[1])
	if eErr != nil {
		return 0, 0, eErr
	}
	if sMin == eMin {
		return 0, 0, fmt.Errorf("maintenance window start and end must differ")
	}
	return sMin, eMin, nil
}
