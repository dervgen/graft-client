package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/graft-common/envelope"
	"github.com/dervgen/graft-common/httpx"
	"github.com/dervgen/graft-common/workspace"
)

// PrewarmDirectNetEnv is the runtime opt-out knob (R-CPP-02) disabling --unshare-net + UDS
// SSRF proxy isolation for prewarm when running in constrained container environments.
const PrewarmDirectNetEnv = "GRAFT_PREWARM_DIRECT_NET"

// ContainerProxySocketPath is the fixed in-sandbox mount path for the host SSRF proxy socket.
const ContainerProxySocketPath = "/tmp/.graft-prewarm-proxy.sock"

// ContainerNetBridgePath is the fixed in-sandbox read-only mount path for the netbridge binary.
const ContainerNetBridgePath = "/run/graft-netbridge"

// PrewarmDirectNetEnabled reports whether prewarm should bypass --unshare-net proxy isolation.
func PrewarmDirectNetEnabled(cfgFlag bool) bool {
	if cfgFlag {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv(PrewarmDirectNetEnv)))
	return v == "1" || v == "true" || v == "yes"
}

// SSRFProxyOptions configures the host-side SSRF-filtered HTTP/CONNECT proxy for prewarm.
type SSRFProxyOptions struct {
	// AllowedPorts restricts CONNECT and plain HTTP target ports (defaults to 80 and 443).
	AllowedPorts []int
	// DialContext overrides the upstream dialer (defaults to httpx.SafeDialContext).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// SkipHostValidation disables envelope.ValidateSafeHost (tests only, with custom DialContext).
	SkipHostValidation bool
}

// SSRFProxy serves an HTTP/HTTPS CONNECT forward proxy over a 0600 Unix Domain Socket,
// ensuring prewarm containers running under `bwrap --unshare-net` can fetch public
// dependencies while physically blocked from reaching host loopback, IMDS, or private LANs.
type SSRFProxy struct {
	sockPath           string
	ln                 net.Listener
	srv                *http.Server
	allowedPorts       map[int]bool
	dialContext        func(ctx context.Context, network, addr string) (net.Conn, error)
	transport          *http.Transport
	skipHostValidation bool

	blockedCount atomic.Int64
	allowedCount atomic.Int64
	closeOnce    sync.Once
}

// StartSSRFProxy starts an SSRF-hardened HTTP/CONNECT forward proxy bound to sockPath (chmod 0600).
func StartSSRFProxy(ctx context.Context, sockPath string, opts SSRFProxyOptions) (*SSRFProxy, error) {
	if strings.TrimSpace(sockPath) == "" {
		return nil, errors.New("sandbox: proxy socket path is required")
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("sandbox: listen proxy unix socket: %w", err)
	}
	if chErr := os.Chmod(sockPath, 0o600); chErr != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("sandbox: chmod proxy socket: %w", chErr)
	}

	ports := map[int]bool{80: true, 443: true}
	if len(opts.AllowedPorts) > 0 {
		ports = make(map[int]bool, len(opts.AllowedPorts))
		for _, p := range opts.AllowedPorts {
			if p > 0 && p <= 65535 {
				ports[p] = true
			}
		}
	}
	dialFn := opts.DialContext
	if dialFn == nil {
		dialFn = httpx.SafeDialContext(&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second})
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialFn,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	p := &SSRFProxy{
		sockPath:           sockPath,
		ln:                 ln,
		allowedPorts:       ports,
		dialContext:        dialFn,
		transport:          tr,
		skipHostValidation: opts.SkipHostValidation,
	}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		_ = p.srv.Serve(ln)
	}()
	go func() {
		<-ctx.Done()
		_ = p.Close()
	}()
	return p, nil
}

// SocketPath returns the host Unix Domain Socket path.
func (p *SSRFProxy) SocketPath() string {
	if p == nil {
		return ""
	}
	return p.sockPath
}

// BlockedCount returns how many SSRF/policy-violating proxy requests were denied.
func (p *SSRFProxy) BlockedCount() int64 {
	if p == nil {
		return 0
	}
	return p.blockedCount.Load()
}

// AllowedCount returns how many upstream connections were permitted.
func (p *SSRFProxy) AllowedCount() int64 {
	if p == nil {
		return 0
	}
	return p.allowedCount.Load()
}

// Close shuts down the proxy listener, closes idle upstream sockets, and removes sockPath.
func (p *SSRFProxy) Close() error {
	if p == nil {
		return nil
	}
	var err error
	p.closeOnce.Do(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = p.srv.Shutdown(shutCtx)
		p.transport.CloseIdleConnections()
		_ = p.ln.Close()
		_ = os.Remove(p.sockPath)
	})
	return err
}

func (p *SSRFProxy) validateHostPort(host, portStr string, defaultPort int) (string, error) {
	h := strings.TrimSpace(host)
	if h == "" {
		return "", errors.New("empty proxy target host")
	}
	port := defaultPort
	if portStr != "" {
		n, err := strconv.Atoi(portStr)
		if err != nil || n <= 0 || n > 65535 {
			return "", fmt.Errorf("invalid proxy target port %q", portStr)
		}
		port = n
	}
	if !p.allowedPorts[port] {
		return "", fmt.Errorf("proxy target port %d is not permitted", port)
	}
	if !p.skipHostValidation {
		if err := envelope.ValidateSafeHost(h); err != nil {
			return "", err
		}
	}
	return net.JoinHostPort(h, strconv.Itoa(port)), nil
}

func (p *SSRFProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlainHTTP(w, r)
}

func (p *SSRFProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, portStr, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
		portStr = "443"
	}
	targetAddr, vErr := p.validateHostPort(host, portStr, 443)
	if vErr != nil {
		p.blockedCount.Add(1)
		http.Error(w, "proxy blocked target: "+vErr.Error(), http.StatusForbidden)
		return
	}

	upConn, dErr := p.dialContext(r.Context(), "tcp", targetAddr)
	if dErr != nil {
		if strings.Contains(strings.ToLower(dErr.Error()), "blocked") ||
			strings.Contains(strings.ToLower(dErr.Error()), "disallowed") ||
			strings.Contains(strings.ToLower(dErr.Error()), "ssrf") {
			p.blockedCount.Add(1)
			http.Error(w, "proxy blocked target: "+dErr.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, "proxy upstream dial failed: "+dErr.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upConn.Close()
		http.Error(w, "proxy hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, hErr := hj.Hijack()
	if hErr != nil {
		_ = upConn.Close()
		return
	}
	p.allowedCount.Add(1)
	_, _ = bufRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = bufRW.Flush()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, bufRW)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = upConn.Close()
	_ = clientConn.Close()
}

func (p *SSRFProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || (!strings.EqualFold(r.URL.Scheme, "http") && !strings.EqualFold(r.URL.Scheme, "https")) {
		p.blockedCount.Add(1)
		http.Error(w, "proxy only permits http/https URLs", http.StatusForbidden)
		return
	}
	defaultPort := 80
	if strings.EqualFold(r.URL.Scheme, "https") {
		defaultPort = 443
	}
	if _, vErr := p.validateHostPort(r.URL.Hostname(), r.URL.Port(), defaultPort); vErr != nil {
		p.blockedCount.Add(1)
		http.Error(w, "proxy blocked target: "+vErr.Error(), http.StatusForbidden)
		return
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "blocked") ||
			strings.Contains(strings.ToLower(err.Error()), "disallowed") ||
			strings.Contains(strings.ToLower(err.Error()), "ssrf") {
			p.blockedCount.Add(1)
			http.Error(w, "proxy blocked target: "+err.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, "proxy upstream request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	p.allowedCount.Add(1)
	stripHopByHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func stripHopByHopHeaders(h http.Header) {
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}

// RunLocalTCPToUDSBridge runs inside an isolated `bwrap --unshare-net` namespace.
// It opens an ephemeral container-local TCP listener on 127.0.0.1:0, forwards every
// TCP connection over the bind-mounted host Unix Domain Socket at udsPath, injects
// HTTP_PROXY/HTTPS_PROXY/NO_PROXY="", and executes cmdArgv until completion.
func RunLocalTCPToUDSBridge(ctx context.Context, udsPath string, cmdArgv []string) error {
	if strings.TrimSpace(udsPath) == "" {
		return errors.New("sandbox bridge: --uds socket path is required")
	}
	if len(cmdArgv) == 0 || strings.TrimSpace(cmdArgv[0]) == "" {
		return errors.New("sandbox bridge: child command argv is required")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("sandbox bridge: listen local loopback: %w", err)
	}
	defer func() { _ = ln.Close() }()

	bridgeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-bridgeCtx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go forwardTCPToUDS(bridgeCtx, c, udsPath)
		}
	}()

	proxyURL := "http://" + ln.Addr().String()
	cmd := exec.CommandContext(bridgeCtx, cmdArgv[0], cmdArgv[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = replaceProxyEnv(os.Environ(), proxyURL)
	workspace.ConfigureCommandCancellation(cmd, 2*time.Second)
	return cmd.Run()
}

func forwardTCPToUDS(ctx context.Context, tcpConn net.Conn, udsPath string) {
	defer func() { _ = tcpConn.Close() }()
	var d net.Dialer
	udsConn, err := d.DialContext(ctx, "unix", udsPath)
	if err != nil {
		return
	}
	defer func() { _ = udsConn.Close() }()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(udsConn, tcpConn)
		if uc, ok := udsConn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(tcpConn, udsConn)
		if tc, ok := tcpConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func replaceProxyEnv(base []string, proxyURL string) []string {
	drop := map[string]bool{
		"HTTP_PROXY":  true,
		"HTTPS_PROXY": true,
		"ALL_PROXY":   true,
		"NO_PROXY":    true,
	}
	out := make([]string, 0, len(base)+6)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && drop[strings.ToUpper(strings.TrimSpace(k))] {
			continue
		}
		out = append(out, kv)
	}
	return append(out,
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"http_proxy="+proxyURL,
		"https_proxy="+proxyURL,
		"NO_PROXY=",
		"no_proxy=",
	)
}
