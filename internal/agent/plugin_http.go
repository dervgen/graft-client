package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/netguard"
	solummcp "github.com/dervgen/solum/mcp"
	solummcpclient "github.com/dervgen/solum/mcp/client"
)

var (
	pluginCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")
	// Supernet overlap guards complement netguard.IsMetadataOrSpecialAddr so wide
	// operator CIDRs (for example 169.0.0.0/8 or 0.0.0.0/0) cannot span blocked ranges.
	pluginAlwaysBlockedSupernetGuards = []netip.Prefix{
		netip.MustParsePrefix("169.254.0.0/16"),     // RFC 3927 IPv4 link-local & cloud metadata
		netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud instance metadata
		netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local
		netip.MustParsePrefix("0.0.0.0/8"),          // RFC 1122 unspecified
		netip.MustParsePrefix("fd00:ec2::/32"),      // AWS EC2 IPv6 instance metadata (IMDSv2)
	}
)

func overlapsBlockedMetadataRange(pfx netip.Prefix) bool {
	if netguard.IsMetadataOrSpecialAddr(pfx.Addr()) {
		return true
	}
	for _, blocked := range pluginAlwaysBlockedSupernetGuards {
		if pfx.Overlaps(blocked) {
			return true
		}
	}
	return false
}

func buildPluginNetguardPolicy(allowCGNATMesh bool, allowedCIDRs []string) (netguard.Policy, error) {
	var allow []netip.Prefix
	if allowCGNATMesh {
		allow = append(allow, pluginCGNATPrefix)
	}
	for _, raw := range allowedCIDRs {
		clean := strings.TrimSpace(raw)
		if clean == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(clean)
		if err != nil {
			return netguard.Policy{}, fmt.Errorf("plugin_http: invalid allowed_cidrs entry %q: %w", raw, err)
		}
		if overlapsBlockedMetadataRange(pfx) {
			return netguard.Policy{}, fmt.Errorf("plugin_http: allowed_cidrs entry %q overlaps permanently blocked metadata/link-local range", raw)
		}
		allow = append(allow, pfx)
	}
	return netguard.Policy{AllowCIDRs: allow}, nil
}

func dialPluginValidatedIP(ctx context.Context, network, addr string, loopbackOnly bool) (net.Conn, error) {
	return dialPluginValidatedIPWithPolicy(ctx, network, addr, loopbackOnly, netguard.Policy{})
}

func dialPluginValidatedIPWithPolicy(ctx context.Context, network, addr string, loopbackOnly bool, policy netguard.Policy) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if isBlockedPluginHost(host) {
		return nil, fmt.Errorf("plugin_http: target %q is permanently blocked", host)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("plugin_http: host %q resolved to no addresses", host)
	}
	var allowed []net.IP
	for _, ia := range ips {
		ip := ia.IP
		parsed, ok := netip.AddrFromSlice(ip)
		if !ok || netguard.IsMetadataOrSpecialAddr(parsed) || isBlockedPluginHost(ip.String()) {
			return nil, fmt.Errorf("plugin_http: target %q resolved to permanently blocked IP %s", host, ip)
		}
		if loopbackOnly {
			if !ip.IsLoopback() {
				return nil, fmt.Errorf("plugin_http: bridge target %q resolved to non-loopback IP %s", host, ip)
			}
		} else if netguard.IsDisallowedAddr(parsed, policy) {
			return nil, fmt.Errorf("plugin_http: target %q resolved to disallowed IP %s", host, ip)
		}
		allowed = append(allowed, ip)
	}
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range allowed {
		conn, dErr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
	}
	return nil, lastErr
}

const (
	pluginProtocolVersion = solummcp.ProtocolVersion20260126
	maxPluginHTTPRedirect = 3
)

type pluginRPCTransport interface {
	rpcCall(ctx context.Context, method string, params any) (json.RawMessage, error)
	rpcNotify(method string, params any) error
	stderrTail() string
	close() error
}

// ValidatePluginURL enforces HTTPS for remote MCP Streamable HTTP endpoints (HTTP allowed on loopback only)
// and permanently blocks cloud metadata, link-local, 0.0.0.0, and Gemini/OAuth domains even if allowlisted.
func ValidatePluginURL(raw string, allowedOrigins []string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("plugin_http: url is required")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return nil, errors.New("plugin_http: url must not contain control characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("plugin_http: invalid url %q", raw)
	}
	if u.User != nil || u.Fragment != "" {
		return nil, errors.New("plugin_http: url must not contain userinfo or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, fmt.Errorf("plugin_http: unsupported scheme %q (expected https or loopback http)", u.Scheme)
	}
	host := strings.Trim(strings.ToLower(u.Hostname()), "[]")
	if host == "" {
		return nil, errors.New("plugin_http: url hostname is required")
	}
	if isBlockedPluginHost(host) {
		return nil, fmt.Errorf("plugin_http: host %q is permanently blocked", host)
	}
	isLoopback := isLoopbackHost(host)
	if scheme == "http" && !isLoopback {
		return nil, fmt.Errorf("plugin_http: non-loopback endpoint %q must use https://", host)
	}
	u.Scheme = scheme
	u.Host = strings.ToLower(u.Host)
	origin := normalizedOrigin(u)
	if len(allowedOrigins) > 0 {
		matched := false
		for _, rawAllowed := range allowedOrigins {
			au, aErr := url.Parse(strings.TrimSpace(rawAllowed))
			if aErr != nil || au.Host == "" {
				continue
			}
			aHost := strings.Trim(strings.ToLower(au.Hostname()), "[]")
			if isBlockedPluginHost(aHost) {
				continue
			}
			au.Scheme = strings.ToLower(au.Scheme)
			au.Host = strings.ToLower(au.Host)
			if normalizedOrigin(au) == origin {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("plugin_http: origin %q is not in allowed_origins", origin)
		}
	}
	return u, nil
}

func normalizedOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isBlockedPluginHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if h == "" || h == "0.0.0.0" || h == "::" {
		return true
	}
	switch h {
	case "gemini.google.com", "bard.google.com", "metadata.google.internal", "metadata.goog", "metadata", "instance-data":
		return true
	}
	if strings.HasSuffix(h, ".gemini.google.com") || strings.HasSuffix(h, ".bard.google.com") || strings.HasSuffix(h, ".metadata.google.internal") {
		return true
	}
	if strings.HasPrefix(h, "oauth-redirect") && strings.HasSuffix(h, ".googleusercontent.com") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return netguard.IsMetadataOrSpecialAddr(addr)
	}
	if netguard.IsNumericOrHexHost(h) {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		if addr, ok := netip.AddrFromSlice(ip); ok && netguard.IsMetadataOrSpecialAddr(addr) {
			return true
		}
		if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return true
		}
	}
	return false
}

func isProtectedHTTPHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "host", "content-length", "content-type", "transfer-encoding", "connection",
		"accept", "mcp-session-id", "mcp-protocol-version", "keep-alive", "proxy-authorization", "te", "trailer", "upgrade":
		return true
	default:
		return false
	}
}

func validateHeaderKV(name, val string) error {
	if isProtectedHTTPHeader(name) {
		return fmt.Errorf("plugin_http: header %q cannot be overridden", name)
	}
	if strings.ContainsAny(name, "\r\n:\x00 ") || strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("plugin_http: invalid characters in header %q", name)
	}
	return nil
}

type pluginHTTPClient struct {
	deps       *DependencyTracker
	headers    http.Header
	oauthStore *PluginOAuthStore
	client     *http.Client
	endpoint   *url.URL
	redactor   *redact.Redactor
	origin     string
	authMode   string
	id         string
	sessionID  string
	timeout    time.Duration
	nextID     atomic.Int64
	sessMu     sync.RWMutex
	closed     atomic.Bool
}

func newPluginHTTPClient(id string, cfg PluginConfig, timeout time.Duration, redactor *redact.Redactor, oauthStore *PluginOAuthStore, deps *DependencyTracker) (*pluginHTTPClient, error) {
	u, err := ValidatePluginURL(cfg.URL, cfg.AllowedOrigins)
	if err != nil {
		return nil, err
	}
	authMode, err := NormalizePluginAuthMode(cfg.AuthMode)
	if err != nil {
		return nil, err
	}
	if authMode == PluginAuthOAuth2 && oauthStore == nil {
		return nil, fmt.Errorf("plugin_http: oauth2 auth_mode configured for %q but oauth store is not initialized", id)
	}
	origin := normalizedOrigin(u)
	hdrs := make(http.Header)
	for k, v := range cfg.Headers {
		if err := validateHeaderKV(k, v); err != nil {
			return nil, err
		}
		hdrs.Set(strings.TrimSpace(k), v)
	}
	if authMode != PluginAuthOAuth2 {
		for hdrName, envName := range cfg.SecretHeaderEnv {
			envKey := strings.TrimSpace(envName)
			if envKey == "" {
				return nil, fmt.Errorf("plugin_http: secret_header_env[%q] host env var name is required", hdrName)
			}
			if isProtectedPluginHostSecretEnvKey(envKey) {
				return nil, fmt.Errorf("plugin_http: secret_header_env[%q] host env var %q is protected", hdrName, envKey)
			}
			val, ok := os.LookupEnv(envKey)
			if !ok || strings.TrimSpace(val) == "" {
				return nil, fmt.Errorf("plugin_http: required host env var %q for header %q is not set", envKey, hdrName)
			}
			if err := validateHeaderKV(hdrName, val); err != nil {
				return nil, err
			}
			if redactor != nil && len(val) >= 8 {
				redactor.RegisterSecret(val)
			}
			hdrs.Set(strings.TrimSpace(hdrName), val)
		}
	}
	netPolicy, err := buildPluginNetguardPolicy(cfg.AllowCGNATMesh, cfg.AllowedCIDRs)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{}
	if defTr, ok := http.DefaultTransport.(*http.Transport); ok && defTr != nil {
		tr = defTr.Clone()
	}
	loopbackOrigin := isLoopbackHost(u.Hostname())
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if loopbackOrigin {
			return dialPluginValidatedIPWithPolicy(ctx, network, addr, true, netPolicy)
		}
		return dialPluginValidatedIPWithPolicy(ctx, network, addr, false, netPolicy)
	}
	cli := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxPluginHTTPRedirect {
				return errors.New("plugin_http: exceeded max redirects")
			}
			ru, rErr := ValidatePluginURL(req.URL.String(), []string{origin})
			if rErr != nil {
				return fmt.Errorf("plugin_http: redirect blocked: %w", rErr)
			}
			if normalizedOrigin(ru) != origin {
				return fmt.Errorf("plugin_http: cross-origin redirect to %q blocked", normalizedOrigin(ru))
			}
			return nil
		},
	}
	return &pluginHTTPClient{
		id:         id,
		endpoint:   u,
		origin:     origin,
		headers:    hdrs,
		authMode:   authMode,
		oauthStore: oauthStore,
		deps:       deps,
		timeout:    timeout,
		client:     cli,
		redactor:   redactor,
	}, nil
}

func (c *pluginHTTPClient) stderrTail() string { return "" }

type pluginHeaderRoundTripper struct {
	base    http.RoundTripper
	headers http.Header
}

func (rt *pluginHeaderRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	for k, vals := range rt.headers {
		if cloned.Header.Get(k) == "" {
			cloned.Header[k] = append([]string(nil), vals...)
		}
	}
	return rt.base.RoundTrip(cloned)
}

// WatchListChanged subscribes to Streamable HTTP SSE notifications/tools/list_changed
// using solum/mcp/client with OAuth2/header authentication and invokes onChanged whenever
// the remote MCP plugin refreshes its active tool catalog (supporting ForgeKit Core-12 dynamic profiles).
func (c *pluginHTTPClient) WatchListChanged(ctx context.Context, maxTools int, onChanged func([]solummcp.Tool)) error {
	if c == nil || c.endpoint == nil {
		return errors.New("plugin_http: client not initialized")
	}
	allowLoopback := isLoopbackHost(c.endpoint.Hostname())
	watchHTTP := *c.client
	if len(c.headers) > 0 {
		base := watchHTTP.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		watchHTTP.Transport = &pluginHeaderRoundTripper{base: base, headers: c.headers.Clone()}
	}
	var tokenProvider func(context.Context) (string, error)
	if c.authMode == PluginAuthOAuth2 && c.oauthStore != nil {
		tokenProvider = func(tCtx context.Context) (string, error) {
			return c.oauthStore.AccessToken(tCtx, c.id, false)
		}
	}
	cli, err := solummcpclient.NewHTTPClient(solummcpclient.HTTPOptions{
		EndpointURL:       c.endpoint.String(),
		ClientName:        "graft-agent",
		ProtocolVersion:   pluginProtocolVersion,
		HTTPClient:        &watchHTTP,
		TokenProvider:     tokenProvider,
		AllowLoopbackHTTP: allowLoopback,
		MaxTools:          maxTools,
	})
	if err != nil {
		return err
	}
	return cli.WatchNotifications(ctx, onChanged)
}

func (c *pluginHTTPClient) setSessionID(sid string) {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return
	}
	c.sessMu.Lock()
	c.sessionID = sid
	c.sessMu.Unlock()
}

func (c *pluginHTTPClient) getSessionID() string {
	c.sessMu.RLock()
	sid := c.sessionID
	c.sessMu.RUnlock()
	return sid
}

func (c *pluginHTTPClient) recordAuthFailure(reason string) {
	if c.deps == nil {
		return
	}
	c.deps.RecordFailure("plugin:"+c.id, toolspec.FailureInfo{
		ErrorClass: toolspec.ErrClassAuthInvalid,
		Hint:       reason,
	})
}

func (c *pluginHTTPClient) doPostOnce(ctx context.Context, payload []byte, bearerToken string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	for k, vals := range c.headers {
		req.Header[k] = append([]string(nil), vals...)
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", pluginProtocolVersion)
	if sid := c.getSessionID(); sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		if c.redactor != nil {
			return nil, errors.New(c.redactor.RedactString(err.Error()))
		}
		return nil, err
	}
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.setSessionID(sid)
	}
	return resp, nil
}

func (c *pluginHTTPClient) doPost(ctx context.Context, payload []byte) (*http.Response, error) {
	if c.closed.Load() {
		return nil, errors.New("plugin_http: plugin closed")
	}
	var bearer string
	if c.authMode == PluginAuthOAuth2 {
		tok, err := c.oauthStore.AccessToken(ctx, c.id, false)
		if err != nil {
			if errors.Is(err, ErrPluginOAuthNotLoggedIn) || errors.Is(err, ErrPluginOAuthExpired) {
				c.recordAuthFailure(fmt.Sprintf("Run 'graft-agent plugin login %s' on your agent machine to re-authenticate.", c.id))
				return nil, fmt.Errorf("plugin_http: %w; run 'graft-agent plugin login %s' on your agent machine to re-authenticate", err, c.id)
			}
			return nil, fmt.Errorf("plugin_http: %w", err)
		}
		bearer = tok
	}
	resp, err := c.doPostOnce(ctx, payload, bearer)
	if err != nil {
		return nil, err
	}
	if c.authMode == PluginAuthOAuth2 && resp.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		newTok, rErr := c.oauthStore.AccessTokenWithFailed(ctx, c.id, bearer, true)
		if rErr != nil {
			if errors.Is(rErr, ErrPluginOAuthNotLoggedIn) || errors.Is(rErr, ErrPluginOAuthExpired) {
				c.recordAuthFailure(fmt.Sprintf("Run 'graft-agent plugin login %s' on your agent machine to re-authenticate.", c.id))
				return nil, fmt.Errorf("plugin_http: %w; run 'graft-agent plugin login %s' on your agent machine to re-authenticate", rErr, c.id)
			}
			return nil, fmt.Errorf("plugin_http: %w", rErr)
		}
		resp, err = c.doPostOnce(ctx, payload, newTok)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized {
			_ = c.oauthStore.MarkAuthExpired(c.id, "upstream returned HTTP 401 after refresh")
			c.recordAuthFailure(fmt.Sprintf("Run 'graft-agent plugin login %s' on your agent machine to re-authenticate.", c.id))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return nil, fmt.Errorf("plugin_http: %w (HTTP 401 after refresh); run 'graft-agent plugin login %s' on your agent machine to re-authenticate", ErrPluginOAuthExpired, c.id)
		}
	}
	if c.authMode != PluginAuthOAuth2 && resp.StatusCode == http.StatusUnauthorized {
		c.recordAuthFailure(fmt.Sprintf("Upstream returned HTTP 401 for plugin %q; verify configured host secret header credentials.", c.id))
	} else if resp.StatusCode == http.StatusForbidden && c.deps != nil {
		c.deps.RecordFailure("plugin:"+c.id, toolspec.FailureInfo{
			ErrorClass: toolspec.ErrClassPermissionDenied,
			Hint:       fmt.Sprintf("Upstream returned HTTP 403 for plugin %q; verify API access and credentials.", c.id),
		})
	}
	if c.deps != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		c.deps.RecordSuccess("plugin:" + c.id)
	}
	return resp, nil
}

func (c *pluginHTTPClient) rpcNotify(method string, params any) error {
	if c.closed.Load() {
		return errors.New("plugin_http: plugin closed")
	}
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	resp, err := c.doPost(ctx, payload)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusMethodNotAllowed {
		return nil
	}
	return fmt.Errorf("plugin_http: notify %q status %d", method, resp.StatusCode)
}

func (c *pluginHTTPClient) rpcCall(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}
	resp, err := c.doPost(ctx, payload)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		msg := strings.TrimSpace(string(body))
		if c.redactor != nil {
			msg = c.redactor.RedactString(msg)
		}
		if msg != "" {
			return nil, fmt.Errorf("plugin_http: %s HTTP %d: %s", method, resp.StatusCode, msg)
		}
		return nil, fmt.Errorf("plugin_http: %s HTTP %d", method, resp.StatusCode)
	}

	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if strings.Contains(ct, "text/event-stream") {
		return readRPCFromSSE(resp.Body, id)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPluginLineBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxPluginLineBytes {
		return nil, errors.New("plugin_http: response exceeds 4 MiB limit")
	}
	return decodeRPCEnvelope(raw, id)
}

func readRPCFromSSE(r io.Reader, wantID int64) (json.RawMessage, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var dataLines []string
	var total int
	for frames := 0; frames < maxPluginRPCFrames*4; frames++ {
		line, err := readLineBounded(br, maxPluginLineBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		s := strings.TrimSuffix(string(line), "\r")
		if s == "" {
			if len(dataLines) > 0 {
				payload := []byte(strings.Join(dataLines, "\n"))
				dataLines = nil
				total = 0
				res, matched, decErr := tryDecodeRPCEnvelope(payload, wantID)
				if decErr != nil {
					return nil, decErr
				}
				if matched {
					return res, nil
				}
			}
			if errors.Is(err, io.EOF) {
				return nil, errors.New("plugin_http: SSE stream ended before matching RPC response")
			}
			continue
		}
		if strings.HasPrefix(s, "data:") {
			chunk := strings.TrimPrefix(s[5:], " ")
			total += len(chunk)
			if total > maxPluginLineBytes {
				return nil, errors.New("plugin_http: SSE event exceeds 4 MiB limit")
			}
			dataLines = append(dataLines, chunk)
		}
		if errors.Is(err, io.EOF) {
			if len(dataLines) > 0 {
				payload := []byte(strings.Join(dataLines, "\n"))
				res, matched, decErr := tryDecodeRPCEnvelope(payload, wantID)
				if decErr != nil {
					return nil, decErr
				}
				if matched {
					return res, nil
				}
			}
			return nil, errors.New("plugin_http: SSE stream ended before matching RPC response")
		}
	}
	return nil, errors.New("plugin_http: exceeded max SSE frames")
}

func decodeRPCEnvelope(raw []byte, wantID int64) (json.RawMessage, error) {
	res, matched, err := tryDecodeRPCEnvelope(raw, wantID)
	if err != nil {
		return nil, err
	}
	if !matched {
		return nil, fmt.Errorf("plugin_http: response did not match request id %d", wantID)
	}
	return res, nil
}

func tryDecodeRPCEnvelope(raw []byte, wantID int64) (json.RawMessage, bool, error) {
	var env struct {
		ID    *int64 `json:"id"`
		Error *struct {
			Message string `json:"message"`
			Code    int    `json:"code"`
		} `json:"error"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, false, err
	}
	if env.ID == nil || *env.ID != wantID {
		return nil, false, nil
	}
	if env.Error != nil {
		return nil, true, fmt.Errorf("rpc error %d: %s", env.Error.Code, env.Error.Message)
	}
	return env.Result, true, nil
}

func (c *pluginHTTPClient) close() error {
	c.closed.Store(true)
	c.client.CloseIdleConnections()
	return nil
}

// ProbePluginBridge checks whether a local DCC/app_bridge TCP or HTTP endpoint is currently reachable.
func ProbePluginBridge(ctx context.Context, bridge *PluginBridgeConfig) error {
	if bridge == nil || bridge.Port <= 0 {
		return nil
	}
	host := strings.TrimSpace(bridge.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", bridge.Port))
	proto := strings.ToLower(strings.TrimSpace(bridge.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	switch proto {
	case "tcp":
		var d net.Dialer
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		conn, err := d.DialContext(pCtx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("bridge tcp %s unreachable: %w", addr, err)
		}
		_ = conn.Close()
		return nil
	case "http":
		p := strings.TrimSpace(bridge.Path)
		if p == "" {
			p = "/"
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		target := "http://" + addr + p
		if _, err := ValidatePluginURL(target, nil); err != nil {
			return err
		}
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(pCtx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		tr := &http.Transport{}
		if defTr, ok := http.DefaultTransport.(*http.Transport); ok && defTr != nil {
			tr = defTr.Clone()
		}
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialPluginValidatedIP(ctx, network, addr, true)
		}
		cli := &http.Client{
			Transport: tr,
			Timeout:   2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := cli.Do(req)
		if err != nil {
			return fmt.Errorf("bridge http %s unreachable: %w", target, err)
		}
		_ = resp.Body.Close()
		return nil
	default:
		return fmt.Errorf("unsupported bridge protocol %q", bridge.Protocol)
	}
}
