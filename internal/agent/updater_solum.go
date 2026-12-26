package agent

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/solum/updater"
)

const (
	updateVerifyWindow      = 5 * time.Minute
	updateStabilityDuration = 60 * time.Second
	maxVerifyCrashCount     = 3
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

// Function aliases forwarding solum/updater helpers for internal/agent callers.
var (
	ResolveDefaultManifestURL = updater.ResolveDefaultManifestURL
	ParseEd25519PubKeys       = updater.ParseEd25519PubKeys
	ParseEd25519PrivKey       = updater.ParseEd25519PrivKey
	BuildAndSignManifest      = updater.BuildAndSignManifest
	VerifyManifestSignature   = updater.VerifyManifestSignature
	VerifyManifestWithPolicy  = updater.VerifyManifestWithPolicy
	ResolveUpdateTargetPath   = updater.ResolveUpdateTargetPath
	DetectUpdateEnvironment   = updater.DetectUpdateEnvironment
	CleanupOldBinary          = updater.CleanupOldBinary
	CleanupOldBinaryIfSafe    = updater.CleanupOldBinaryIfSafe
	InstallStagedBinary       = updater.InstallStagedBinary
	RollbackFromBackup        = updater.RollbackFromBackup
	RunSelfUpdate             = updater.RunSelfUpdate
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
