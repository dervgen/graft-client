package protocol

import (
	"regexp"
	"strings"
)

// Unified health warning codes shared between graft-console and graft-agent.
const (
	HealthNotPaired          = "not-paired"
	HealthConsoleUnreachable = "console-unreachable"
	HealthSSEReadTimeout     = "sse-read-timeout"
	HealthCaptivePortal      = "captive-portal"
	HealthClockSkew          = "clock-skew"
	HealthPolicyStale        = "policy-stale"
	HealthTokenExpiringSoon  = "token-expiring-soon"
	HealthClientOutdated     = "client-outdated"
	HealthSandboxDegraded    = "sandbox-degraded"
	HealthRelayDegraded      = "relay-degraded"

	// MaxHealthCodes bounds warning codes reported per heartbeat.
	MaxHealthCodes = 16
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

// SanitizeHealthCodes filters, lowercases, deduplicates, and bounds health warning codes.
func SanitizeHealthCodes(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, min(len(in), MaxHealthCodes))
	out := make([]string, 0, min(len(in), MaxHealthCodes))
	for _, raw := range in {
		if len(out) >= MaxHealthCodes {
			break
		}
		code := strings.ToLower(strings.TrimSpace(raw))
		if code == "" || len(code) > MaxHealthCodeLen || !healthCodePattern.MatchString(code) {
			continue
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		out = append(out, code)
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
