package protocol

import (
	"regexp"
	"strings"
)

// Unified health warning codes shared between graft-console and graft-agent.
const (
	HealthNotPaired            = "not-paired"
	HealthConsoleUnreachable   = "console-unreachable"
	HealthSSEReadTimeout       = "sse-read-timeout"
	HealthCaptivePortal        = "captive-portal"
	HealthClockSkew            = "clock-skew"
	HealthPolicyStale          = "policy-stale"
	HealthTokenExpiringSoon    = "token-expiring-soon"
	HealthClientOutdated       = "client-outdated"
	HealthSandboxDegraded      = "sandbox-degraded"
	HealthRelayDegraded        = "relay-degraded"
	HealthWorkerCrashLoop      = "worker-crash-loop"
	HealthWorkerRestarted      = "worker-restarted"
	HealthBinaryVersionSkew    = "binary-version-skew"
	HealthConsolePostFailing   = "console-post-failing"
	HealthGitHubDegraded       = "github-degraded"
	HealthGitLabDegraded       = "gitlab-degraded"
	HealthPluginDegraded       = "plugin-degraded"
	HealthAuditDBDegraded      = "audit-db-degraded"
	HealthDiskLow              = "disk-low"
	HealthOfflineEventsPending = "offline-events-pending"
	HealthAutoUpdateFailed     = "auto-update-failed"

	// MaxHealthCodes bounds warning codes reported per heartbeat.
	MaxHealthCodes = 32
	// MaxHealthCodeLen bounds each warning code string length.
	MaxHealthCodeLen = 48
	// MaxDeviceTags bounds tags assigned to an auth key or device.
	MaxDeviceTags = 16
	// MaxDeviceTagLen bounds each tag string length (including "tag:" prefix).
	MaxDeviceTagLen = 48
)

var (
	healthCodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
	deviceTagPattern  = regexp.MustCompile(`^tag:[a-z0-9][a-z0-9_-]{0,43}$`)
)

// HealthCodeSeverity returns the canonical severity ("error", "warn", or "info") for code.
func HealthCodeSeverity(code string) string {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case HealthConsoleUnreachable, HealthCaptivePortal, HealthWorkerCrashLoop, HealthConsolePostFailing:
		return "error"
	case HealthNotPaired, HealthSandboxDegraded, HealthOfflineEventsPending:
		return "info"
	default:
		return "warn"
	}
}

func healthSeverityRank(code string) int {
	switch HealthCodeSeverity(code) {
	case "error":
		return 3
	case "warn":
		return 2
	default:
		return 1
	}
}

// SanitizeHealthCodes filters, lowercases, deduplicates, and bounds health warning codes.
// When more than MaxHealthCodes valid codes are provided, error > warn > info are preserved first.
func SanitizeHealthCodes(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	all := make([]string, 0, len(in))
	for _, raw := range in {
		code := strings.ToLower(strings.TrimSpace(raw))
		if code == "" || len(code) > MaxHealthCodeLen || !healthCodePattern.MatchString(code) {
			continue
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		all = append(all, code)
	}
	if len(all) <= MaxHealthCodes {
		if len(all) == 0 {
			return nil
		}
		return all
	}
	// Stable bucket selection preserving error > warn > info priority within MaxHealthCodes.
	out := make([]string, 0, MaxHealthCodes)
	for rank := 3; rank >= 1 && len(out) < MaxHealthCodes; rank-- {
		for _, c := range all {
			if len(out) >= MaxHealthCodes {
				break
			}
			if healthSeverityRank(c) == rank {
				out = append(out, c)
			}
		}
	}
	return out
}

// SanitizeTags filters, lowercases, deduplicates, and bounds "tag:<slug>" device tags.
func SanitizeTags(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, min(len(in), MaxDeviceTags))
	out := make([]string, 0, min(len(in), MaxDeviceTags))
	for _, raw := range in {
		if len(out) >= MaxDeviceTags {
			break
		}
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "" || len(tag) > MaxDeviceTagLen || !deviceTagPattern.MatchString(tag) {
			continue
		}
		if _, dup := seen[tag]; dup {
			continue
		}
		seen[tag] = struct{}{}
		out = append(out, tag)
	}
	return out
}
