package telemetry

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

const redactedMarker = "[REDACTED]"

const sensitiveKeyPattern = `(?:(?:[a-z0-9_-]*[_-])?(?:access_token|refresh_token|id_token|client_secret|oauth_hmac_secret|hmac_secret_b64|hmac_secret|owner_passphrase|passphrase|password|api_key|secret_key|signing_key|encryption_key|client_key|session_key|secret|token|private_key|private_key_pem|aws_secret_access_key|credentials_json|cookie_secret|key_encryption_key|master_key|authorization|set-cookie|cookie|code_verifier|csrf|ticket|accesstoken|refreshtoken|idtoken|clientsecret|apikey|privatekey|codeverifier|masterkey|keyencryptionkey)|(?:github|api|git)_pat|pat)`

var (
	reGitHubToken           = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{8,}\b`)
	reGitHubPAT             = regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{12,}\b`)
	reGraftClientSecret     = regexp.MustCompile(`\bgcs_[A-Za-z0-9_]{12,}\b`)
	reGraftAccessToken      = regexp.MustCompile(`\bgrft1\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reGraftRefreshToken     = regexp.MustCompile(`\bgrftr1_[A-Za-z0-9_-]{16,}\b`)
	reGraftAuthCode         = regexp.MustCompile(`\b(?:code|rdt)_[a-fA-F0-9]{16,}\b`)
	reOIDCCookie            = regexp.MustCompile(`(?i)\b(graft_oidc_(?:sess|tx)(?:=|%3d))([^;&\s"']+)`)
	reGoogleADCToken        = regexp.MustCompile(`\b(?:ya29\.[A-Za-z0-9\-._~+/]+=*|1(?://|%2[fF]%2[fF])[A-Za-z0-9\-._~+/]{12,})`)
	reJWT                   = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reGoogleAPIKey          = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)
	reSKSecretKey           = regexp.MustCompile(`\b(?:sk|rk)[-_](?:proj-|ant-|live[_-]|test[_-])?[A-Za-z0-9_-]{20,}\b`)
	rePlatformPAT           = regexp.MustCompile(`\b(?:glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|AGE-SECRET-KEY-1[0-9A-Z]{20,})\b`)
	reAWSAccessKeyID        = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reSlackToken            = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	reGitAccessToken        = regexp.MustCompile(`(?i)((?:x-access-token|oauth2)|https?://[^:/\s@?#]+):[^@\s/]+@`)
	reURLSingleUserinfo     = regexp.MustCompile(`(?i)(https?://)[^:/\s@?#]+@`)
	reAuthBearer            = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*`)
	reAuthBasic             = regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/=]+`)
	reSensitiveCookieHeader = regexp.MustCompile(`(?i)\b((?:Cookie|Set-Cookie)\s*:\s*)(?:(?:[-A-Za-z0-9!#$%&'*+.^_|~]+=(?:\\"(?:\\\\.|[^"\\])*\\"|"(?:\\.|[^"\r\n])*"|'(?:\\.|[^'\r\n])*'|[^;\s\r\n}"']+)|[^;\r\n}"']+)(?:\s*;\s*(?:[-A-Za-z0-9!#$%&'*+.^_|~]+=(?:\\"(?:\\\\.|[^"\\])*\\"|"(?:\\.|[^"\r\n])*"|'(?:\\.|[^'\r\n])*'|[^;\s\r\n}"']+)|[^;\r\n}"']+))*|\\"(?:\\\\.|[^"\\])*\\"|"(?:\\.|[^"\r\n])*"|'(?:\\.|[^'\r\n])*')`)
	reSensitiveHeader       = regexp.MustCompile(`(?i)\b((?:Authorization|X-Api-Key|Private-Token|X-Auth-Token|X-Access-Token|X-Gitlab-Token|X-Csrf-Token|X-Forwarded-Authorization|Proxy-Authorization)\s*:\s*)(?:\\"(?:\\\\.|[^"\\])*\\"|"(?:\\.|[^"\r\n])*"|'(?:\\.|[^'\r\n])*'|[A-Za-z]+\s+[A-Za-z0-9._-]+="(?:\\.|[^"\r\n])*"(?:\s*,\s*[A-Za-z0-9._-]+="(?:\\.|[^"\r\n])*")*|[^\r\n}"']+)`)
	reSensitiveQuery        = regexp.MustCompile(`(?i)([?&](?:code|state)(?:=|%3d)|(?:^|[?&\s;"',])` + sensitiveKeyPattern + `(?:=|%3d))([^&\s"';]+)`)
	reSensitiveJSON         = regexp.MustCompile(`(?i)("` + sensitiveKeyPattern + `"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")`)
	reSensitivePyDict       = regexp.MustCompile(`(?i)('` + sensitiveKeyPattern + `'\s*:\s*')([^'\\]*(?:\\.[^'\\]*)*)(')`)
	reSensitiveEscJSON      = regexp.MustCompile(`(?i)(\\"` + sensitiveKeyPattern + `\\"\s*:\s*\\")((?:\\\\.|[^\\"])*)(\\")`)
	rePEMPrivateKey         = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)`)
)

const maxRedactorLiterals = 512

var sensitiveMapKeys = []string{
	"authorization",
	"cookie",
	"set-cookie",
	"token",
	"access_token",
	"refresh_token",
	"id_token",
	"secret",
	"client_secret",
	"oauth_hmac_secret",
	"hmac_secret",
	"hmac_secret_b64",
	"cookie_secret",
	"key_encryption_key",
	"master_key",
	"secret_key",
	"signing_key",
	"encryption_key",
	"client_key",
	"session_key",
	"csrf",
	"private_key",
	"private_key_pem",
	"aws_secret_access_key",
	"credentials_json",
	"ticket",
	"passphrase",
	"owner_passphrase",
	"password",
	"code_verifier",
	"pat",
	"api_key",
	"accesstoken",
	"refreshtoken",
	"idtoken",
	"clientsecret",
	"apikey",
	"privatekey",
	"codeverifier",
	"masterkey",
	"keyencryptionkey",
}

type secretGroup struct {
	key      string
	variants []string
}

// Redactor scrubs credentials, tokens, passphrases, and PEM private keys from logs and telemetry payloads.
type Redactor struct {
	mu       sync.RWMutex
	pinned   []string
	groups   []secretGroup
	literals []string
}

// NewRedactor constructs a Redactor preloaded with any pinned startup secret literals.
func NewRedactor(secrets ...string) *Redactor {
	r := &Redactor{}
	for _, s := range secrets {
		r.PinSecret(s)
	}
	return r
}

func buildSecretCandidates(secret string) (string, []string) {
	trimmed := strings.TrimSpace(secret)
	if len(trimmed) < 6 {
		return "", nil
	}
	candidates := []string{trimmed}
	add := func(v string) {
		if len(v) >= 6 && !slices.Contains(candidates, v) {
			candidates = append(candidates, v)
		}
	}
	if escaped := url.QueryEscape(trimmed); escaped != trimmed {
		add(escaped)
	}
	if strings.ContainsAny(trimmed, "\n\r\"\\/=") {
		jsonEsc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`).Replace(trimmed)
		if jsonEsc != trimmed {
			add(jsonEsc)
		}
		jsonEscFull := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "/", `\/`, "=", `\u003d`).Replace(trimmed)
		if jsonEscFull != trimmed {
			add(jsonEscFull)
		}
		if slashEsc := strings.ReplaceAll(trimmed, "/", `\/`); slashEsc != trimmed {
			add(slashEsc)
		}
		if eqEsc := strings.ReplaceAll(trimmed, "=", `\u003d`); eqEsc != trimmed {
			add(eqEsc)
		}
	}
	b64Git := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + trimmed))
	if len(b64Git) >= 12 {
		add(b64Git)
	}
	return trimmed, candidates
}

// PinSecret registers a startup/bootstrap secret literal that is never evicted by dynamic rotations.
func (r *Redactor) PinSecret(secret string) {
	if r == nil {
		return
	}
	_, candidates := buildSecretCandidates(secret)
	if len(candidates) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	for _, cand := range candidates {
		if !slices.Contains(r.pinned, cand) {
			r.pinned = append(r.pinned, cand)
			changed = true
		}
	}
	if changed {
		r.rebuildLiteralsLocked()
	}
}

// RegisterSecret adds a non-trivial runtime secret literal (>= 6 bytes) and its encoded variants.
// Dynamic secrets are evicted atomically per logical secret in LRU/FIFO order once variant count exceeds maxRedactorLiterals.
func (r *Redactor) RegisterSecret(secret string) {
	if r == nil {
		return
	}
	key, candidates := buildSecretCandidates(secret)
	if len(candidates) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Refresh recency if already registered as a dynamic secret.
	for i, g := range r.groups {
		if g.key == key {
			if i == len(r.groups)-1 {
				return
			}
			r.groups = append(append(slices.Clone(r.groups[:i]), r.groups[i+1:]...), g)
			return
		}
	}
	totalDynamic := 0
	for _, g := range r.groups {
		totalDynamic += len(g.variants)
	}
	for totalDynamic+len(candidates) > maxRedactorLiterals && len(r.groups) > 0 {
		totalDynamic -= len(r.groups[0].variants)
		r.groups = r.groups[1:]
	}
	r.groups = append(r.groups, secretGroup{key: key, variants: candidates})
	r.rebuildLiteralsLocked()
}

func (r *Redactor) rebuildLiteralsLocked() {
	next := make([]string, 0, len(r.pinned)+len(r.groups)*2)
	seen := make(map[string]struct{}, len(r.pinned)+len(r.groups)*2)
	for _, p := range r.pinned {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			next = append(next, p)
		}
	}
	for _, g := range r.groups {
		for _, v := range g.variants {
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				next = append(next, v)
			}
		}
	}
	sort.Slice(next, func(i, j int) bool {
		if len(next[i]) != len(next[j]) {
			return len(next[i]) > len(next[j])
		}
		return next[i] < next[j]
	})
	// Copy-on-write slice swap lets RedactString snapshot r.literals under RLock and iterate outside the lock.
	r.literals = next
}

// RedactString replaces secret patterns and registered literal secrets in s.
func (r *Redactor) RedactString(s string) string {
	if s == "" {
		return ""
	}
	out := s
	out = rePEMPrivateKey.ReplaceAllString(out, redactedMarker)
	out = reGitHubPAT.ReplaceAllString(out, "github_pat_"+redactedMarker)
	out = reGitHubToken.ReplaceAllString(out, redactedMarker)
	out = reGraftClientSecret.ReplaceAllString(out, "gcs_"+redactedMarker)
	out = reGraftAccessToken.ReplaceAllString(out, "grft1."+redactedMarker)
	out = reGraftRefreshToken.ReplaceAllString(out, "grftr1_"+redactedMarker)
	out = reGraftAuthCode.ReplaceAllString(out, redactedMarker)
	out = reOIDCCookie.ReplaceAllString(out, "${1}"+redactedMarker)
	out = reGoogleADCToken.ReplaceAllString(out, redactedMarker)
	out = reJWT.ReplaceAllString(out, redactedMarker)
	out = reGoogleAPIKey.ReplaceAllString(out, redactedMarker)
	out = reSKSecretKey.ReplaceAllString(out, redactedMarker)
	out = rePlatformPAT.ReplaceAllString(out, redactedMarker)
	out = reAWSAccessKeyID.ReplaceAllString(out, redactedMarker)
	out = reSlackToken.ReplaceAllString(out, redactedMarker)
	out = reGitAccessToken.ReplaceAllString(out, "${1}:"+redactedMarker+"@")
	out = reURLSingleUserinfo.ReplaceAllString(out, "${1}"+redactedMarker+"@")
	out = reAuthBearer.ReplaceAllString(out, "Bearer "+redactedMarker)
	out = reAuthBasic.ReplaceAllString(out, "Basic "+redactedMarker)
	out = reSensitiveCookieHeader.ReplaceAllString(out, "${1}"+redactedMarker)
	out = reSensitiveHeader.ReplaceAllString(out, "${1}"+redactedMarker)
	out = reSensitiveQuery.ReplaceAllString(out, "${1}"+redactedMarker)
	out = reSensitiveJSON.ReplaceAllString(out, "${1}"+redactedMarker+"${3}")
	out = reSensitivePyDict.ReplaceAllString(out, "${1}"+redactedMarker+"${3}")
	out = reSensitiveEscJSON.ReplaceAllString(out, "${1}"+redactedMarker+"${3}")

	if r != nil {
		r.mu.RLock()
		lits := r.literals
		r.mu.RUnlock()
		for _, lit := range lits {
			if strings.Contains(out, lit) {
				out = strings.ReplaceAll(out, lit, redactedMarker)
			}
		}
	}
	return out
}

// normalizeKeyForSensitivity folds hyphens and camelCase boundaries into snake_case lowercase.
func normalizeKeyForSensitivity(key string) string {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed) + 4)
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c == '-' || c == '.' || c == ' ' {
			if b.Len() > 0 && b.String()[b.Len()-1] != '_' {
				b.WriteByte('_')
			}
			continue
		}
		if c >= 'A' && c <= 'Z' {
			if i > 0 {
				prev := trimmed[i-1]
				prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
				nextLower := i+1 < len(trimmed) && trimmed[i+1] >= 'a' && trimmed[i+1] <= 'z'
				prevUpper := prev >= 'A' && prev <= 'Z'
				if (prevLowerOrDigit || (prevUpper && nextLower)) && b.Len() > 0 && b.String()[b.Len()-1] != '_' {
					b.WriteByte('_')
				}
			}
			b.WriteByte(c + ('a' - 'A'))
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// IsSensitiveKey reports whether a map or log attribute key should always be masked.
func IsSensitiveKey(key string) bool {
	norm := normalizeKeyForSensitivity(key)
	if norm == "" {
		return false
	}
	for _, pat := range sensitiveMapKeys {
		normPat := strings.ReplaceAll(pat, "-", "_")
		if normPat == "pat" {
			if norm == "pat" || norm == "github_pat" || norm == "api_pat" || norm == "git_pat" {
				return true
			}
			continue
		}
		if norm == normPat || strings.HasSuffix(norm, "_"+normPat) {
			return true
		}
	}
	return false
}

// RedactAny deep-copies and redacts strings, slices, and maps.
func (r *Redactor) RedactAny(v any) any {
	switch val := v.(type) {
	case nil:
		return nil
	case string:
		return r.RedactString(val)
	case []byte:
		return r.RedactString(string(val))
	case json.RawMessage:
		return json.RawMessage(r.RedactString(string(val)))
	case error:
		return r.RedactString(val.Error())
	case []string:
		out := make([]string, len(val))
		for i, item := range val {
			out[i] = r.RedactString(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = r.RedactAny(item)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(val))
		for i, m := range val {
			if m == nil {
				continue
			}
			cp := make(map[string]any, len(m))
			for k, item := range m {
				if IsSensitiveKey(k) {
					cp[k] = redactedMarker
				} else {
					cp[k] = r.RedactAny(item)
				}
			}
			out[i] = cp
		}
		return out
	case []map[string]string:
		out := make([]map[string]string, len(val))
		for i, m := range val {
			if m == nil {
				continue
			}
			cp := make(map[string]string, len(m))
			for k, item := range m {
				if IsSensitiveKey(k) {
					cp[k] = redactedMarker
				} else {
					cp[k] = r.RedactString(item)
				}
			}
			out[i] = cp
		}
		return out
	case map[string][]string:
		out := make(map[string][]string, len(val))
		for k, items := range val {
			if IsSensitiveKey(k) {
				red := make([]string, len(items))
				for i := range red {
					red[i] = redactedMarker
				}
				out[k] = red
			} else {
				cp := make([]string, len(items))
				for i, item := range items {
					cp[i] = r.RedactString(item)
				}
				out[k] = cp
			}
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, item := range val {
			if IsSensitiveKey(k) {
				out[k] = redactedMarker
			} else {
				out[k] = r.RedactString(item)
			}
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			if IsSensitiveKey(k) {
				out[k] = redactedMarker
			} else {
				out[k] = r.RedactAny(item)
			}
		}
		return out
	case fmt.Stringer:
		return r.RedactString(val.String())
	default:
		return v
	}
}
