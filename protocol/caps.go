package protocol

import (
	"regexp"
	"strconv"
	"strings"
)

// Named capability flags exchanged via DeviceCodeRequest/AgentHeartbeatRequest.
const (
	CapSSEHelloV1          = "sse_hello_v1"
	CapPolicyPullV1        = "policy_pull_v1"
	CapTaskKillV1          = "task_kill_v1"
	CapTokenRotateV1       = "token_rotate_v1"
	CapHealthReportV1      = "health_report_v1"
	CapAuthKeyV1           = "auth_key_v1"
	CapWebRTCViewV1        = "webrtc_view_v1"
	CapRemoteConfigReadV1  = "remote_config_read_v1"
	CapRemoteConfigApplyV1 = "remote_config_apply_v1"
	CapConfigProposalV1    = "config_proposal_v1"
	CapSecretIntakeE2EV1   = "secret_intake_e2e_v1"
	CapHotReloadFullV1     = "hot_reload_full_v1"
	CapGitLabBridgeV1      = "gitlab_bridge_v1"
	CapDepHealthV1         = "dep_health_v1"
	CapIncidentSyncV1      = "incident_sync_v1"
	CapDiagProbeV1         = "diag_probe_v1"
	CapSupervisedWorkerV1  = "supervised_worker_v1"
	CapCallAttributionV1   = "call_attribution_v1"

	// MaxExtCaps bounds named capability flags accepted per device.
	MaxExtCaps = 64
	// MaxExtCapLen bounds each named capability string length.
	MaxExtCapLen = 48
)

var extCapPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,47}$`)

// ParseCapVer parses an X-Graft-Cap-Ver header value, defaulting to 1 when absent or invalid.
func ParseCapVer(raw string) int {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v <= 0 {
		return 1
	}
	return v
}

// SanitizeExtCaps filters, lowercases, deduplicates, and bounds named capability flags.
func SanitizeExtCaps(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, min(len(in), MaxExtCaps))
	out := make([]string, 0, min(len(in), MaxExtCaps))
	for _, raw := range in {
		if len(out) >= MaxExtCaps {
			break
		}
		capName := strings.ToLower(strings.TrimSpace(raw))
		if capName == "" || len(capName) > MaxExtCapLen || !extCapPattern.MatchString(capName) {
			continue
		}
		if _, dup := seen[capName]; dup {
			continue
		}
		seen[capName] = struct{}{}
		out = append(out, capName)
	}
	return out
}

// FormatCursor encodes an epoch-scoped SSE event cursor ("<boot_epoch>:<seq>").
// When bootEpoch is empty, it falls back to the legacy plain integer form.
func FormatCursor(bootEpoch string, seq int64) string {
	ep := strings.TrimSpace(bootEpoch)
	if ep == "" {
		return strconv.FormatInt(seq, 10)
	}
	return ep + ":" + strconv.FormatInt(seq, 10)
}

// ParseCursor parses either an epoch-scoped cursor ("<boot_epoch>:<seq>") or a legacy integer ID.
func ParseCursor(raw string) (bootEpoch string, seq int64, hasEpoch bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, false
	}
	if ep, seqStr, ok := strings.Cut(s, ":"); ok {
		n, err := strconv.ParseInt(strings.TrimSpace(seqStr), 10, 64)
		ep = strings.TrimSpace(ep)
		if err != nil || n <= 0 || ep == "" {
			return "", 0, false
		}
		return ep, n, true
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return "", 0, false
	}
	return "", n, false
}
