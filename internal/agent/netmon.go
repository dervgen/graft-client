package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

// networkFingerprint returns a stable hash of non-loopback unicast IP addresses
// currently assigned to up network interfaces so Wi-Fi/VPN changes trigger fast reconnects.
func networkFingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var addrs []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		ifAddrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, a := range ifAddrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			addrs = append(addrs, iface.Name+"="+ipNet.IP.String())
		}
	}
	slices.Sort(addrs)
	sum := sha256.Sum256([]byte(strings.Join(addrs, "\n")))
	return hex.EncodeToString(sum[:8])
}

// detectWallClockJump reports whether wall clock progressed significantly differently
// from monotonic time (indicating OS suspend/resume or NTP step).
func detectWallClockJump(prevWall, curWall time.Time, threshold time.Duration) bool {
	if prevWall.IsZero() || curWall.IsZero() || threshold <= 0 {
		return false
	}
	wallDelta := curWall.Round(0).Sub(prevWall.Round(0))
	monoDelta := curWall.Sub(prevWall)
	diff := wallDelta - monoDelta
	if diff < 0 {
		diff = -diff
	}
	return diff > threshold
}

// looksLikeCaptivePortal detects HTML interception pages returned with HTTP 200
// on JSON or SSE endpoints.
func looksLikeCaptivePortal(contentType string, bodyPrefix []byte) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.HasPrefix(ct, "text/html") || strings.HasPrefix(ct, "application/xhtml+xml") {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(string(bodyPrefix)))
	return strings.HasPrefix(trimmed, "<!doctype html") || strings.HasPrefix(trimmed, "<html")
}

func newAgentTransport() *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		ForceAttemptHTTP2:     true,
	}
}
