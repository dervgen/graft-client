package envelope

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

const defaultSafeHTTPTimeout = 10 * time.Second

var extraBlockedDialCIDRs = mustParseCIDRs([]string{
	"100.64.0.0/10",      // CGNAT / Tailscale / Headscale mesh
	"192.0.0.0/24",       // IETF protocol assignments
	"198.18.0.0/15",      // benchmarking
	"240.0.0.0/4",        // reserved
	"255.255.255.255/32", // limited broadcast
	"64:ff9b::/96",       // NAT64 well-known prefix
	"64:ff9b:1::/48",     // NAT64 local-use prefix
})

func mustParseCIDRs(raws []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(raws))
	for _, raw := range raws {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			panic("invalid CIDR " + raw + ": " + err.Error())
		}
		out = append(out, n)
	}
	return out
}

// IsDisallowedDialIP reports whether ip must be blocked by SSRF-hardened outbound dialers.
func IsDisallowedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || IsMetadataOrSpecialIP(ip) {
		return true
	}
	for _, n := range extraBlockedDialCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// NewSafeHTTPClient builds an HTTP client with DNS-rebinding-resistant SSRF dial filtering,
// Proxy disabled (so env proxies cannot bypass IP filtering), and automatic redirects disabled.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultSafeHTTPTimeout
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return nil, splitErr
		}
		ips, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if lookupErr != nil {
			return nil, lookupErr
		}
		for _, ipAddr := range ips {
			if IsDisallowedDialIP(ipAddr.IP) {
				return nil, fmt.Errorf("refusing connection to restricted IP %s", ipAddr.IP.String())
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		var lastErr error
		for _, ipAddr := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
