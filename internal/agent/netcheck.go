package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/dervgen/graft-client/protocol"
)

// NetcheckOptions configures a RunNetcheck diagnostic sweep.
type NetcheckOptions struct {
	ConsoleURL         string
	Token              string
	ClientVersion      string
	SandboxTier        protocol.SandboxTier
	Timeout            time.Duration
	SSEBufferThreshold time.Duration
	HTTPClient         *http.Client // optional test override
}

// ProxyInfo exposes non-sensitive proxy configuration status without credentials.
type ProxyInfo struct {
	HTTPProxy  string `json:"http_proxy,omitempty"`
	HTTPSProxy string `json:"https_proxy,omitempty"`
	NoProxy    string `json:"no_proxy,omitempty"`
}

// DNSProbe reports DNS lookup outcome and latency.
type DNSProbe struct {
	OK         bool     `json:"ok"`
	Host       string   `json:"host,omitempty"`
	Addrs      []string `json:"addrs,omitempty"`
	DurationMS int64    `json:"duration_ms"`
	Error      string   `json:"error,omitempty"`
}

// TLSProbe reports TLS handshake outcome and certificate expiration.
type TLSProbe struct {
	OK        bool      `json:"ok"`
	Skipped   bool      `json:"skipped,omitempty"`
	Version   string    `json:"version,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	DaysLeft  int       `json:"days_left,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// HTTPProbe reports /healthz reachability and captive portal detection.
type HTTPProbe struct {
	OK            bool   `json:"ok"`
	Status        int    `json:"status,omitempty"`
	CaptivePortal bool   `json:"captive_portal,omitempty"`
	RTTMS         int64  `json:"rtt_ms"`
	Error         string `json:"error,omitempty"`
}

// MetaProbe reports /api/v1/meta compatibility with the running graft-agent version.
type MetaProbe struct {
	OK                      bool   `json:"ok"`
	ServerVersion           string `json:"server_version,omitempty"`
	MinAgentVersion         string `json:"min_agent_version,omitempty"`
	RecommendedAgentVersion string `json:"recommended_agent_version,omitempty"`
	CapVer                  int    `json:"cap_ver,omitempty"`
	ClientOutdated          bool   `json:"client_outdated,omitempty"`
	UpdateRecommended       bool   `json:"update_recommended,omitempty"`
	CaptivePortal           bool   `json:"captive_portal,omitempty"`
	Error                   string `json:"error,omitempty"`
}

// SSEProbe checks whether proxies allow unbuffered text/event-stream responses.
type SSEProbe struct {
	OK              bool   `json:"ok"`
	Skipped         bool   `json:"skipped,omitempty"`
	FirstFrameMS    int64  `json:"first_frame_ms"`
	BufferedSuspect bool   `json:"buffered_suspect,omitempty"`
	CaptivePortal   bool   `json:"captive_portal,omitempty"`
	Error           string `json:"error,omitempty"`
}

// NetcheckReport captures a structured connectivity and compatibility diagnostic sweep.
type NetcheckReport struct {
	Timestamp        time.Time            `json:"timestamp"`
	ConsoleURL       string               `json:"console_url"`
	OS               string               `json:"os"`
	Arch             string               `json:"arch"`
	Version          string               `json:"version"`
	SandboxTier      protocol.SandboxTier `json:"sandbox_tier,omitempty"`
	Proxy            ProxyInfo            `json:"proxy"`
	DNS              DNSProbe             `json:"dns"`
	TLS              TLSProbe             `json:"tls"`
	Healthz          HTTPProbe            `json:"healthz"`
	Meta             MetaProbe            `json:"meta"`
	SSE              SSEProbe             `json:"sse"`
	ClockSkewMS      int64                `json:"clock_skew_ms,omitempty"`
	ClockSkewWarning bool                 `json:"clock_skew_warning,omitempty"`
	GitPresent       bool                 `json:"git_present"`
	RGPresent        bool                 `json:"rg_present"`
	BwrapPresent     bool                 `json:"bwrap_present"`
	Warnings         []string             `json:"warnings,omitempty"`
}

func redactProxyURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return "<configured>"
	}
	if u.User != nil {
		u.User = url.User("***")
	}
	return u.String()
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func binPresent(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// RunNetcheck executes DNS, TLS, proxy, /healthz, /api/v1/meta, unbuffered SSE, clock skew, and local tool probes.
func RunNetcheck(ctx context.Context, opts NetcheckOptions) NetcheckReport {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	sseThreshold := opts.SSEBufferThreshold
	if sseThreshold <= 0 {
		sseThreshold = 2 * time.Second
	}
	rep := NetcheckReport{
		Timestamp:   time.Now().UTC(),
		ConsoleURL:  strings.TrimRight(strings.TrimSpace(opts.ConsoleURL), "/"),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		Version:     opts.ClientVersion,
		SandboxTier: opts.SandboxTier,
		Proxy: ProxyInfo{
			HTTPProxy:  redactProxyURL(os.Getenv("HTTP_PROXY")),
			HTTPSProxy: redactProxyURL(os.Getenv("HTTPS_PROXY")),
			NoProxy:    strings.TrimSpace(os.Getenv("NO_PROXY")),
		},
		GitPresent:   binPresent("git"),
		RGPresent:    binPresent("rg"),
		BwrapPresent: binPresent("bwrap"),
	}
	base, err := protocol.ValidateConsoleURL(rep.ConsoleURL)
	if err != nil {
		rep.Healthz.Error = err.Error()
		rep.Warnings = append(rep.Warnings, "invalid-console-url")
		return rep
	}
	rep.ConsoleURL = base
	parsed, _ := url.Parse(base)
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	// 1. DNS lookup.
	rep.DNS.Host = host
	dnsCtx, dnsCancel := context.WithTimeout(ctx, timeout)
	tDNS := time.Now()
	addrs, dnsErr := net.DefaultResolver.LookupHost(dnsCtx, host)
	dnsCancel()
	rep.DNS.DurationMS = time.Since(tDNS).Milliseconds()
	if dnsErr != nil {
		rep.DNS.Error = dnsErr.Error()
		rep.Warnings = append(rep.Warnings, protocol.HealthConsoleUnreachable)
	} else {
		rep.DNS.OK = true
		if len(addrs) > 8 {
			addrs = addrs[:8]
		}
		rep.DNS.Addrs = addrs
	}

	// 2. TLS handshake (when using https and no HTTP proxy override).
	if parsed.Scheme != "https" {
		rep.TLS.Skipped = true
	} else if rep.Proxy.HTTPSProxy != "" {
		rep.TLS.Skipped = true
	} else {
		dialer := &net.Dialer{Timeout: timeout}
		conn, tlsErr := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, port), &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
		if tlsErr != nil {
			rep.TLS.Error = tlsErr.Error()
			rep.Warnings = append(rep.Warnings, protocol.HealthConsoleUnreachable)
		} else {
			st := conn.ConnectionState()
			rep.TLS.OK = true
			rep.TLS.Version = tlsVersionName(st.Version)
			if len(st.PeerCertificates) > 0 {
				exp := st.PeerCertificates[0].NotAfter.UTC()
				rep.TLS.ExpiresAt = exp
				rep.TLS.DaysLeft = int(time.Until(exp) / (24 * time.Hour))
				if rep.TLS.DaysLeft < 14 {
					rep.Warnings = append(rep.Warnings, "tls-expiring-soon")
				}
			}
			_ = conn.Close()
		}
	}

	cli := opts.HTTPClient
	if cli == nil {
		cli = newAgentHTTPClient(timeout)
	}

	// 3. /healthz probe & Captive Portal check.
	hzReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/healthz", nil)
	tHZ := time.Now()
	hzResp, hzErr := cli.Do(hzReq)
	rep.Healthz.RTTMS = time.Since(tHZ).Milliseconds()
	if hzErr != nil {
		rep.Healthz.Error = hzErr.Error()
		rep.Warnings = append(rep.Warnings, protocol.HealthConsoleUnreachable)
	} else {
		data, _ := io.ReadAll(io.LimitReader(hzResp.Body, 16*1024))
		_ = hzResp.Body.Close()
		rep.Healthz.Status = hzResp.StatusCode
		if hzResp.StatusCode == http.StatusOK && looksLikeCaptivePortal(hzResp.Header.Get("Content-Type"), data) {
			rep.Healthz.CaptivePortal = true
			rep.Warnings = append(rep.Warnings, protocol.HealthCaptivePortal)
		} else if hzResp.StatusCode >= 200 && hzResp.StatusCode < 300 {
			rep.Healthz.OK = true
		} else {
			rep.Healthz.Error = fmt.Sprintf("HTTP %d", hzResp.StatusCode)
		}
	}

	// 4. /api/v1/meta version compatibility & cap_ver probe.
	metaReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/meta", nil)
	metaReq.Header.Set("X-Graft-Protocol", protocol.ProtocolVersion)
	metaResp, metaErr := cli.Do(metaReq)
	if metaErr != nil {
		rep.Meta.Error = metaErr.Error()
	} else {
		data, _ := io.ReadAll(io.LimitReader(metaResp.Body, 64*1024))
		_ = metaResp.Body.Close()
		if metaResp.StatusCode == http.StatusOK && looksLikeCaptivePortal(metaResp.Header.Get("Content-Type"), data) {
			rep.Meta.CaptivePortal = true
			rep.Warnings = append(rep.Warnings, protocol.HealthCaptivePortal)
		} else if metaResp.StatusCode == http.StatusOK {
			var m struct {
				ServerVersion           string `json:"server_version"`
				MinAgentVersion         string `json:"min_agent_version"`
				RecommendedAgentVersion string `json:"recommended_agent_version"`
				CapVer                  int    `json:"cap_ver"`
			}
			if uErr := json.Unmarshal(data, &m); uErr == nil {
				rep.Meta.OK = true
				rep.Meta.ServerVersion = m.ServerVersion
				rep.Meta.MinAgentVersion = m.MinAgentVersion
				rep.Meta.RecommendedAgentVersion = m.RecommendedAgentVersion
				rep.Meta.CapVer = m.CapVer
				if m.MinAgentVersion != "" && CompareSemVer(opts.ClientVersion, m.MinAgentVersion) < 0 {
					rep.Meta.ClientOutdated = true
					rep.Warnings = append(rep.Warnings, protocol.HealthClientOutdated)
				} else if m.RecommendedAgentVersion != "" && CompareSemVer(opts.ClientVersion, m.RecommendedAgentVersion) < 0 {
					rep.Meta.UpdateRecommended = true
					rep.Warnings = append(rep.Warnings, "update-available")
				}
			} else {
				rep.Meta.Error = uErr.Error()
			}
		} else {
			rep.Meta.Error = fmt.Sprintf("HTTP %d", metaResp.StatusCode)
		}
	}

	// 5. Unbuffered SSE probe + clock skew (requires paired token).
	if strings.TrimSpace(opts.Token) == "" {
		rep.SSE.Skipped = true
	} else {
		sseCtx, sseCancel := context.WithTimeout(ctx, timeout)
		sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, base+"/api/v1/agent/netcheck-stream", nil)
		sseReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(opts.Token))
		sseReq.Header.Set("Accept", "text/event-stream")
		sseReq.Header.Set(protocol.HeaderCapVer, fmt.Sprintf("%d", protocol.CapVerCurrent))
		tSSE := time.Now().UTC()
		sseResp, sseErr := cli.Do(sseReq)
		if sseErr != nil {
			sseCancel()
			rep.SSE.Error = sseErr.Error()
		} else {
			ct := sseResp.Header.Get("Content-Type")
			if sseResp.StatusCode == http.StatusOK && looksLikeCaptivePortal(ct, nil) {
				rep.SSE.CaptivePortal = true
				rep.Warnings = append(rep.Warnings, protocol.HealthCaptivePortal)
			} else if sseResp.StatusCode == http.StatusOK {
				ev, rErr := protocol.NewSSEReader(sseResp.Body).Next()
				firstFrame := time.Since(tSSE)
				rep.SSE.FirstFrameMS = firstFrame.Milliseconds()
				if rErr != nil {
					rep.SSE.Error = rErr.Error()
				} else {
					rep.SSE.OK = true
					if firstFrame > sseThreshold {
						rep.SSE.BufferedSuspect = true
						rep.Warnings = append(rep.Warnings, "sse-proxy-buffered")
					}
					var p struct {
						ServerTime time.Time `json:"server_time"`
					}
					if json.Unmarshal([]byte(ev.Data), &p) == nil && !p.ServerTime.IsZero() {
						skew := p.ServerTime.Sub(tSSE.Add(firstFrame / 2))
						rep.ClockSkewMS = skew.Milliseconds()
						if skew < 0 {
							skew = -skew
						}
						if skew > clockSkewWarnThreshold {
							rep.ClockSkewWarning = true
							rep.Warnings = append(rep.Warnings, protocol.HealthClockSkew)
						}
					}
				}
			} else {
				rep.SSE.Error = fmt.Sprintf("HTTP %d", sseResp.StatusCode)
			}
			_ = sseResp.Body.Close()
			sseCancel()
		}
	}

	rep.Warnings = protocol.SanitizeHealthCodes(rep.Warnings)
	return rep
}

// FormatNetcheck renders a human-readable diagnostic summary for CLI output.
func FormatNetcheck(r NetcheckReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "console_url=%s os=%s/%s version=%s sandbox_tier=%s\n", r.ConsoleURL, r.OS, r.Arch, r.Version, r.SandboxTier)
	fmt.Fprintf(&b, "dns: ok=%v host=%s addrs=%s rtt=%dms", r.DNS.OK, r.DNS.Host, strings.Join(r.DNS.Addrs, ","), r.DNS.DurationMS)
	if r.DNS.Error != "" {
		fmt.Fprintf(&b, " error=%q", r.DNS.Error)
	}
	b.WriteByte('\n')
	if r.TLS.Skipped {
		b.WriteString("tls: skipped\n")
	} else {
		fmt.Fprintf(&b, "tls: ok=%v version=%s days_left=%d", r.TLS.OK, r.TLS.Version, r.TLS.DaysLeft)
		if r.TLS.Error != "" {
			fmt.Fprintf(&b, " error=%q", r.TLS.Error)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "proxy: http=%q https=%q no_proxy=%q\n", r.Proxy.HTTPProxy, r.Proxy.HTTPSProxy, r.Proxy.NoProxy)
	fmt.Fprintf(&b, "healthz: ok=%v status=%d rtt=%dms captive_portal=%v", r.Healthz.OK, r.Healthz.Status, r.Healthz.RTTMS, r.Healthz.CaptivePortal)
	if r.Healthz.Error != "" {
		fmt.Fprintf(&b, " error=%q", r.Healthz.Error)
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "meta: ok=%v server=%s min_agent=%s recommended=%s cap_ver=%d outdated=%v", r.Meta.OK, r.Meta.ServerVersion, r.Meta.MinAgentVersion, r.Meta.RecommendedAgentVersion, r.Meta.CapVer, r.Meta.ClientOutdated)
	if r.Meta.Error != "" {
		fmt.Fprintf(&b, " error=%q", r.Meta.Error)
	}
	b.WriteByte('\n')
	if r.SSE.Skipped {
		b.WriteString("sse_probe: skipped (not paired)\n")
	} else {
		fmt.Fprintf(&b, "sse_probe: ok=%v first_frame=%dms buffered_suspect=%v captive_portal=%v", r.SSE.OK, r.SSE.FirstFrameMS, r.SSE.BufferedSuspect, r.SSE.CaptivePortal)
		if r.SSE.Error != "" {
			fmt.Fprintf(&b, " error=%q", r.SSE.Error)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "clock_skew_ms=%d warning=%v\n", r.ClockSkewMS, r.ClockSkewWarning)
	fmt.Fprintf(&b, "tools: git=%v rg=%v bwrap=%v\n", r.GitPresent, r.RGPresent, r.BwrapPresent)
	if len(r.Warnings) > 0 {
		fmt.Fprintf(&b, "warnings=%s\n", strings.Join(r.Warnings, ","))
	} else {
		b.WriteString("warnings=none\n")
	}
	return b.String()
}
