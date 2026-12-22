package protocol

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/dervgen/graft-common/deviceauth"
)

var (
	userIDPattern       = regexp.MustCompile(`^usr_[a-f0-9]{16,32}$`)
	agentIDPattern      = regexp.MustCompile(`^agt_[a-f0-9]{12,32}$`)
	pluginIDPattern     = regexp.MustCompile(`^plg_[a-f0-9]{12,32}$`)
	callIDPattern       = regexp.MustCompile(`^call_[a-f0-9]{16,32}$`)
	rtcSessionIDPattern = regexp.MustCompile(`^rtc_[a-f0-9]{16,32}$`)
	progNamePattern     = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	ansiEscapeRE        = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
)

// ValidateUserID checks canonical user identifiers.
func ValidateUserID(id string) error {
	if !userIDPattern.MatchString(id) {
		return fmt.Errorf("protocol: invalid user_id %q", id)
	}
	return nil
}

// ValidateAgentID checks canonical agent identifiers.
func ValidateAgentID(id string) error {
	if !agentIDPattern.MatchString(id) {
		return fmt.Errorf("protocol: invalid agent_id %q", id)
	}
	return nil
}

// ValidatePluginID checks canonical plugin identifiers.
func ValidatePluginID(id string) error {
	if !pluginIDPattern.MatchString(id) {
		return fmt.Errorf("protocol: invalid plugin_id %q", id)
	}
	return nil
}

// ValidateCallID checks canonical call identifiers.
func ValidateCallID(id string) error {
	if !callIDPattern.MatchString(id) {
		return fmt.Errorf("protocol: invalid call_id %q", id)
	}
	return nil
}

// ValidateRTCSessionID checks canonical WebRTC signaling session identifiers.
func ValidateRTCSessionID(id string) error {
	if !rtcSessionIDPattern.MatchString(id) {
		return fmt.Errorf("protocol: invalid rtc session_id %q", id)
	}
	return nil
}

// ValidateRTCSignal validates an opaque WebRTC signaling frame before blind relay.
func ValidateRTCSignal(msg RTCSignalMessage) error {
	if err := ValidateRTCSessionID(msg.SessionID); err != nil {
		return err
	}
	if msg.AgentID != "" {
		if err := ValidateAgentID(msg.AgentID); err != nil {
			return err
		}
	}
	switch msg.Kind {
	case "offer", "answer":
		if strings.TrimSpace(msg.SDP) == "" {
			return fmt.Errorf("protocol: rtc %s requires non-empty sdp", msg.Kind)
		}
		if len(msg.SDP) > MaxRTCSDPBytes {
			return fmt.Errorf("protocol: rtc %s sdp exceeds %d bytes", msg.Kind, MaxRTCSDPBytes)
		}
		if strings.ContainsRune(msg.SDP, '\x00') {
			return fmt.Errorf("protocol: rtc %s sdp contains NUL byte", msg.Kind)
		}
	case "candidate":
		if len(msg.Candidate) > MaxRTCCandidateBytes {
			return fmt.Errorf("protocol: rtc candidate exceeds %d bytes", MaxRTCCandidateBytes)
		}
		if len(msg.SDPMid) > 64 || strings.ContainsRune(msg.Candidate, '\x00') || strings.ContainsRune(msg.SDPMid, '\x00') {
			return errors.New("protocol: invalid rtc ice candidate metadata")
		}
	case "close", "error":
		if len(msg.Code) > 64 || len(msg.Reason) > 256 || strings.ContainsRune(msg.Code, '\x00') || strings.ContainsRune(msg.Reason, '\x00') {
			return errors.New("protocol: invalid rtc close/error metadata")
		}
	default:
		return fmt.Errorf("protocol: invalid rtc signal kind %q", msg.Kind)
	}
	return nil
}

// ValidateUserCode checks human-readable pairing codes (e.g. "GRFT-7K4M").
func ValidateUserCode(code string) error {
	return deviceauth.ValidateUserCode(code)
}

// ValidateConsoleURL ensures agents and plugins only connect to HTTPS origins (HTTP allowed on loopback only).
func ValidateConsoleURL(raw string) (string, error) {
	return deviceauth.ValidateServerURL(raw)
}

// ValidateChunk enforces bounded streaming stdout/stderr uploads.
func ValidateChunk(c CallChunkRequest) error {
	switch c.Stream {
	case "stdout", "stderr", "status":
	default:
		return fmt.Errorf("protocol: invalid chunk stream %q", c.Stream)
	}
	if c.Seq < 0 {
		return errors.New("protocol: chunk seq must be non-negative")
	}
	if len(c.Data) > MaxChunkBytes {
		return fmt.Errorf("protocol: chunk exceeds %d bytes", MaxChunkBytes)
	}
	return nil
}

// ValidateResult enforces bounded agent tool responses before forwarding to MCP clients.
func ValidateResult(r CallResult) error {
	if len(r.Text) > MaxResultTextBytes {
		return fmt.Errorf("protocol: result text exceeds %d bytes", MaxResultTextBytes)
	}
	if len(r.Images) > MaxImagesPerResult {
		return fmt.Errorf("protocol: result contains %d images (max %d)", len(r.Images), MaxImagesPerResult)
	}
	for i, img := range r.Images {
		switch strings.ToLower(strings.TrimSpace(img.MIMEType)) {
		case "image/png", "image/jpeg", "image/gif", "image/webp":
		default:
			return fmt.Errorf("protocol: image[%d] unsupported mime_type %q", i, img.MIMEType)
		}
		if len(img.Data) == 0 || len(img.Data) > MaxImageBytes {
			return fmt.Errorf("protocol: image[%d] invalid data length %d", i, len(img.Data))
		}
	}
	return nil
}

// ValidateCommandRule verifies an argv-prefix fast-approve rule.
func ValidateCommandRule(r CommandRule) error {
	if r.Effect != "allow" && r.Effect != "deny" {
		return fmt.Errorf("protocol: invalid rule effect %q (expected allow or deny)", r.Effect)
	}
	if !progNamePattern.MatchString(r.Program) {
		return fmt.Errorf("protocol: invalid rule program %q", r.Program)
	}
	if len(r.Prefix) > 16 {
		return errors.New("protocol: rule prefix exceeds 16 arguments")
	}
	for _, arg := range r.Prefix {
		if len(arg) > 256 || strings.ContainsRune(arg, '\x00') {
			return errors.New("protocol: invalid rule prefix argument")
		}
	}
	if utf8.RuneCountInString(r.Note) > 200 {
		return errors.New("protocol: rule note exceeds 200 characters")
	}
	return nil
}

// ValidatePolicyDocument validates a user policy document before persisting or syncing.
func ValidatePolicyDocument(p PolicyDocument) error {
	switch p.DefaultMode {
	case "review", "ask", "auto", "turbo":
	default:
		return fmt.Errorf("protocol: invalid default_mode %q", p.DefaultMode)
	}
	for tier := range p.TierOverrides {
		if tier != "A" && tier != "B" && tier != "C" {
			return fmt.Errorf("protocol: invalid tier override key %q", tier)
		}
	}
	if len(p.CommandRules) > MaxPolicyRules {
		return fmt.Errorf("protocol: policy exceeds %d command rules", MaxPolicyRules)
	}
	for i, rule := range p.CommandRules {
		if err := ValidateCommandRule(rule); err != nil {
			return fmt.Errorf("command_rules[%d]: %w", i, err)
		}
	}
	return nil
}

func normalizeRuleProgram(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.LastIndexAny(s, `/\`); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.TrimSuffix(strings.ToLower(s), ".exe")
}

// EvaluateCommandRules evaluates argv against rules with deny-wins precedence.
// Returns "deny", "allow", or "" (no rule matched).
func EvaluateCommandRules(argv []string, rules []CommandRule) string {
	if len(argv) == 0 {
		return ""
	}
	prog := normalizeRuleProgram(argv[0])
	matchedAllow := false
	for _, rule := range rules {
		ruleProg := normalizeRuleProgram(rule.Program)
		if prog != ruleProg {
			continue
		}
		if len(argv)-1 < len(rule.Prefix) {
			continue
		}
		match := true
		for i, want := range rule.Prefix {
			if argv[i+1] != want {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		if rule.Effect == "deny" {
			return "deny"
		}
		if rule.Effect == "allow" {
			matchedAllow = true
		}
	}
	if matchedAllow {
		return "allow"
	}
	return ""
}

// StripANSI removes ANSI escape sequences and normalizes control characters for safe plain-text UI display.
func StripANSI(s string) string {
	clean := ansiEscapeRE.ReplaceAllString(s, "")
	clean = strings.ReplaceAll(clean, "\r\n", "\n")
	clean = strings.ReplaceAll(clean, "\r", "\n")
	var b strings.Builder
	b.Grow(len(clean))
	for _, r := range clean {
		if r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
