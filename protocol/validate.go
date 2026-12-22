package protocol

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	userIDPattern   = regexp.MustCompile(`^usr_[a-f0-9]{16,32}$`)
	agentIDPattern  = regexp.MustCompile(`^agt_[a-f0-9]{12,32}$`)
	pluginIDPattern = regexp.MustCompile(`^plg_[a-f0-9]{12,32}$`)
	callIDPattern   = regexp.MustCompile(`^call_[a-f0-9]{16,32}$`)
	userCodePattern = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`)
	progNamePattern = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	ansiEscapeRE    = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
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

// ValidateUserCode checks human-readable pairing codes (e.g. "GRFT-7K4M").
func ValidateUserCode(code string) error {
	if !userCodePattern.MatchString(strings.ToUpper(strings.TrimSpace(code))) {
		return fmt.Errorf("protocol: invalid user_code %q", code)
	}
	return nil
}

// ValidateConsoleURL ensures agents and plugins only connect to HTTPS origins (HTTP allowed on loopback only).
func ValidateConsoleURL(raw string) (string, error) {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", errors.New("protocol: console URL must not contain control characters")
		}
	}
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("protocol: console URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("protocol: invalid console URL %q", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("protocol: console URL must not include userinfo, query, or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		host := strings.Trim(strings.ToLower(u.Hostname()), "[]")
		if host != "localhost" {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return "", errors.New("protocol: console URL must use https:// (http:// permitted on loopback only)")
			}
		}
	default:
		return "", fmt.Errorf("protocol: unsupported console URL scheme %q", u.Scheme)
	}
	u.Scheme = scheme
	u.Host = strings.ToLower(u.Host)
	return strings.TrimRight(u.String(), "/"), nil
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
