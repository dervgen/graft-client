package sandbox

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSRFProxyBlocksLoopbackMetadataAndPrivateTargets(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sockPath := filepath.Join(t.TempDir(), "proxy.sock")
	proxy, err := StartSSRFProxy(ctx, sockPath, SSRFProxyOptions{})
	if err != nil {
		t.Fatalf("StartSSRFProxy: %v", err)
	}
	defer func() { _ = proxy.Close() }()

	// Local TCP listener simulating host LocalAPI (must be blocked by SSRFProxy).
	localAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("HOST_SECRET_API"))
	}))
	defer localAPI.Close()

	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
			Proxy: func(*http.Request) (*url.URL, error) {
				return url.Parse("http://unix-proxy")
			},
		},
	}

	blockedHTTP := []string{
		localAPI.URL + "/local/v1/status",
		"http://127.0.0.1:80/secret",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/internal",
		"http://[::1]:80/",
		"http://localhost/admin",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://0x7f000001/",
		"http://example.com:22/",
	}
	for _, target := range blockedHTTP {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if rErr != nil {
			t.Fatalf("NewRequest(%q): %v", target, rErr)
		}
		resp, err := udsClient.Do(req)
		if err != nil {
			t.Fatalf("proxy HTTP request %q transport err: %v", target, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for %q, got %d (%q)", target, resp.StatusCode, string(body))
		}
	}

	// Verify HTTPS CONNECT also rejects loopback, IMDS, private LAN, and non-443/80 ports.
	blockedConnect := []string{
		"127.0.0.1:443",
		"169.254.169.254:443",
		"[::1]:443",
		"10.0.0.1:443",
		"localhost:443",
		"metadata.google.internal:443",
		"example.com:22",
	}
	for _, hostPort := range blockedConnect {
		conn, dErr := net.Dial("unix", sockPath)
		if dErr != nil {
			t.Fatalf("dial unix proxy: %v", dErr)
		}
		_, _ = conn.Write([]byte("CONNECT " + hostPort + " HTTP/1.1\r\nHost: " + hostPort + "\r\n\r\n"))
		resp, pErr := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if pErr == nil && resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		_ = conn.Close()
		if pErr != nil {
			t.Fatalf("read CONNECT response for %q: %v", hostPort, pErr)
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected CONNECT 403 Forbidden for %q, got %d", hostPort, resp.StatusCode)
		}
	}

	if proxy.BlockedCount() < int64(len(blockedHTTP)+len(blockedConnect)) {
		t.Fatalf("expected BlockedCount >= %d, got %d", len(blockedHTTP)+len(blockedConnect), proxy.BlockedCount())
	}
	if proxy.AllowedCount() != 0 {
		t.Fatalf("expected AllowedCount == 0, got %d", proxy.AllowedCount())
	}
}

func TestSSRFProxyForwardsPermittedUpstreamViaUDS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("UPSTREAM_OK:" + r.URL.Path))
	}))
	defer upstream.Close()
	uParsed, _ := url.Parse(upstream.URL)

	sockPath := filepath.Join(t.TempDir(), "proxy-allow.sock")
	proxy, err := StartSSRFProxy(ctx, sockPath, SSRFProxyOptions{
		AllowedPorts:       []int{80, 443},
		SkipHostValidation: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, uParsed.Host)
		},
	})
	if err != nil {
		t.Fatalf("StartSSRFProxy: %v", err)
	}
	defer func() { _ = proxy.Close() }()

	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
			Proxy: func(*http.Request) (*url.URL, error) {
				return url.Parse("http://unix-proxy")
			},
		},
	}
	resp, err := udsClient.Get("http://packages.example.com/pkg/v1")
	if err != nil {
		t.Fatalf("proxied GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "UPSTREAM_OK:/pkg/v1") {
		t.Fatalf("unexpected proxied response: %d %q", resp.StatusCode, string(body))
	}
	if proxy.AllowedCount() != 1 {
		t.Fatalf("expected AllowedCount == 1, got %d", proxy.AllowedCount())
	}
}
