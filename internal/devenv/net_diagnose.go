package devenv

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// EcosystemProbeResult captures host-side reachability and active mirror/proxy metadata
// for one development ecosystem (RFC-0027 dev_env net_diagnose).
type EcosystemProbeResult struct {
	Ecosystem       string `json:"ecosystem"`
	ProbeURL        string `json:"probe_url"`
	ActiveMirror    string `json:"active_mirror,omitempty"`
	SuggestedMirror string `json:"suggested_mirror,omitempty"`
	Reachable       bool   `json:"reachable"`
	StatusCode      int    `json:"status_code,omitempty"`
	LatencyMS       int64  `json:"latency_ms"`
	ErrorHint       string `json:"error_hint,omitempty"`
}

// NetDiagnoseReport summarizes host proxy settings (credentials redacted) and per-ecosystem
// mirror/upstream connectivity checks.
type NetDiagnoseReport struct {
	HTTPProxy  string                 `json:"http_proxy,omitempty"`
	HTTPSProxy string                 `json:"https_proxy,omitempty"`
	NoProxy    string                 `json:"no_proxy,omitempty"`
	Results    []EcosystemProbeResult `json:"results"`
}

// CNMirrors returns a curated mainland-China-friendly mirror preset for restricted networks.
func CNMirrors() MirrorConfig {
	cfg := DefaultMirrors()
	cfg.GoProxy = "https://goproxy.cn,direct"
	cfg.NPMRegistry = "https://registry.npmmirror.com"
	cfg.PyPIIndexURL = "https://pypi.tuna.tsinghua.edu.cn/simple/"
	cfg.RustupDistServer = "https://rsproxy.cn"
	cfg.RustupUpdateRoot = "https://rsproxy.cn/rustup"
	return cfg
}

// RedactProxyURL strips any embedded userinfo (user:pass@) from a proxy URL before
// returning it in diagnostic outputs or logs.
func RedactProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil {
		return "[INVALID_PROXY_URL]"
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	return u.String()
}

// ValidateProxyURL validates a non-secret HTTP/HTTPS/SOCKS5 proxy URL and rejects
// embedded plaintext credentials, control characters, or invalid schemes.
func ValidateProxyURL(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if hasControlOrWhitespace(trimmed) || strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("%w: %s contains disallowed whitespace, control characters, or leading dash", ErrInvalidRequest, field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%w: invalid %s URL", ErrInvalidRequest, field)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: %s must not embed plaintext credentials in URL", ErrInvalidRequest, field)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" && scheme != "socks5" && scheme != "socks5h" {
		return "", fmt.Errorf("%w: %s scheme %q must be http, https, socks5, or socks5h", ErrInvalidRequest, field, u.Scheme)
	}
	return trimmed, nil
}

type ecosystemProbeTarget struct {
	id              string
	probeURL        string
	activeMirror    string
	suggestedMirror string
}

func buildProbeTargets(mirrors MirrorConfig, requested []string) []ecosystemProbeTarget {
	all := []ecosystemProbeTarget{
		{
			id:              "go",
			probeURL:        firstGoProxyURL(mirrors.GoProxy, "https://proxy.golang.org/"),
			activeMirror:    mirrors.GoProxy,
			suggestedMirror: "https://goproxy.cn,direct",
		},
		{
			id:              "npm",
			probeURL:        strings.TrimRight(nonEmpty(mirrors.NPMRegistry, "https://registry.npmjs.org"), "/") + "/-/ping",
			activeMirror:    mirrors.NPMRegistry,
			suggestedMirror: "https://registry.npmmirror.com/",
		},
		{
			id:              "bazel",
			probeURL:        firstNonEmpty(mirrors.BCRURLs, "https://bcr.bazel.build") + "/bazel_registry.json",
			activeMirror:    firstNonEmpty(mirrors.BCRURLs, "https://bcr.bazel.build"),
			suggestedMirror: "Configure mirror_set(bazel) or offline --repository_cache/--distdir",
		},
		{
			id:              "github",
			probeURL:        nonEmpty(mirrors.GitHubMirrorURL, "https://api.github.com/zen"),
			activeMirror:    nonEmpty(mirrors.GitHubMirrorURL, "https://github.com"),
			suggestedMirror: "Configure HTTPS_PROXY via proxy_set for reliable GitHub API/Git push",
		},
		{
			id:              "docker",
			probeURL:        firstNonEmpty(mirrors.DockerRegistryMirrors, "https://registry-1.docker.io") + "/v2/",
			activeMirror:    firstNonEmpty(mirrors.DockerRegistryMirrors, "https://registry-1.docker.io"),
			suggestedMirror: "Configure daemon.json registry-mirrors or HTTPS_PROXY",
		},
		{
			id:              "python",
			probeURL:        nonEmpty(mirrors.PyPIIndexURL, "https://pypi.org/simple/"),
			activeMirror:    mirrors.PyPIIndexURL,
			suggestedMirror: "https://pypi.tuna.tsinghua.edu.cn/simple/",
		},
		{
			id:              "rust",
			probeURL:        nonEmpty(mirrors.RustupDistServer, "https://index.crates.io/config.json"),
			activeMirror:    nonEmpty(mirrors.RustupDistServer, "https://static.rust-lang.org"),
			suggestedMirror: "https://rsproxy.cn",
		},
	}

	if len(requested) == 0 {
		return all
	}
	want := make(map[string]bool, len(requested))
	for _, r := range requested {
		k := strings.ToLower(strings.TrimSpace(r))
		if k == "pnpm" || k == "yarn" || k == "bun" {
			k = "npm"
		}
		if k == "uv" || k == "pip" {
			k = "python"
		}
		if k == "cargo" {
			k = "rust"
		}
		want[k] = true
	}
	var filtered []ecosystemProbeTarget
	for _, t := range all {
		if want[t.id] {
			filtered = append(filtered, t)
		}
	}
	return filtered
}

// DiagnoseNetwork runs bounded concurrent connectivity probes against configured mirrors
// and upstreams for Go, npm/pnpm, Bazel, GitHub, Docker, Python, and Rust.
func DiagnoseNetwork(ctx context.Context, mirrors MirrorConfig, ecosystems []string, client *http.Client) NetDiagnoseReport {
	httpProxy := nonEmpty(mirrors.HTTPProxy, nonEmpty(os.Getenv("HTTP_PROXY"), os.Getenv("http_proxy")))
	httpsProxy := nonEmpty(mirrors.HTTPSProxy, nonEmpty(os.Getenv("HTTPS_PROXY"), os.Getenv("https_proxy")))
	noProxy := nonEmpty(mirrors.NoProxy, nonEmpty(os.Getenv("NO_PROXY"), os.Getenv("no_proxy")))

	report := NetDiagnoseReport{
		HTTPProxy:  RedactProxyURL(httpProxy),
		HTTPSProxy: RedactProxyURL(httpsProxy),
		NoProxy:    noProxy,
	}

	targets := buildProbeTargets(mirrors, ecosystems)
	if client == nil {
		client = buildDiagnoseHTTPClient(httpProxy, httpsProxy, noProxy)
	}

	results := make([]EcosystemProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, tgt ecosystemProbeTarget) {
			defer wg.Done()
			results[idx] = probeOneEcosystem(ctx, client, tgt)
		}(i, target)
	}
	wg.Wait()
	report.Results = results
	return report
}

func probeOneEcosystem(ctx context.Context, client *http.Client, tgt ecosystemProbeTarget) EcosystemProbeResult {
	res := EcosystemProbeResult{
		Ecosystem:       tgt.id,
		ProbeURL:        tgt.probeURL,
		ActiveMirror:    tgt.activeMirror,
		SuggestedMirror: tgt.suggestedMirror,
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	start := time.Now()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodHead, tgt.probeURL, nil)
	if err != nil {
		res.LatencyMS = time.Since(start).Milliseconds()
		res.ErrorHint = fmt.Sprintf("invalid probe URL: %v", err)
		return res
	}
	resp, err := client.Do(req)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.ErrorHint = fmt.Sprintf("unreachable (%v); consider configuring mirror or proxy", err)
		return res
	}
	_ = resp.Body.Close()
	res.StatusCode = resp.StatusCode
	// Docker Registry /v2/ returns 401 Unauthorized when reachable without auth; 2xx/3xx/401/405 indicate network reachability.
	res.Reachable = resp.StatusCode >= 200 && resp.StatusCode < 500
	if !res.Reachable {
		res.ErrorHint = fmt.Sprintf("upstream returned HTTP %d", resp.StatusCode)
	}
	return res
}

func buildDiagnoseHTTPClient(httpProxy, httpsProxy, noProxy string) *http.Client {
	tr, ok := http.DefaultTransport.(*http.Transport)
	var cloned *http.Transport
	if ok && tr != nil {
		cloned = tr.Clone()
	} else {
		cloned = &http.Transport{}
	}
	httpProxyURL, _ := url.Parse(strings.TrimSpace(httpProxy))
	httpsProxyURL, _ := url.Parse(strings.TrimSpace(httpsProxy))
	noProxyList := parseNoProxyList(noProxy)

	cloned.Proxy = func(req *http.Request) (*url.URL, error) {
		if req != nil && req.URL != nil && hostMatchesNoProxy(req.URL.Hostname(), noProxyList) {
			return nil, nil
		}
		if req != nil && req.URL != nil {
			switch strings.ToLower(req.URL.Scheme) {
			case "https":
				if httpsProxyURL != nil && httpsProxyURL.Host != "" {
					return httpsProxyURL, nil
				}
			case "http":
				if httpProxyURL != nil && httpProxyURL.Host != "" {
					return httpProxyURL, nil
				}
			}
		}
		return http.ProxyFromEnvironment(req)
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: cloned,
	}
}

func parseNoProxyList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if tok := strings.ToLower(strings.TrimSpace(part)); tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func hostMatchesNoProxy(host string, rules []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	for _, rule := range rules {
		if rule == "*" || h == rule {
			return true
		}
		if strings.HasPrefix(rule, ".") && strings.HasSuffix(h, rule) {
			return true
		}
		if !strings.HasPrefix(rule, ".") && strings.HasSuffix(h, "."+rule) {
			return true
		}
	}
	return false
}

func firstGoProxyURL(raw, fallback string) string {
	for _, part := range strings.Split(raw, ",") {
		tok := strings.TrimSpace(part)
		if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
			return tok
		}
	}
	return fallback
}

func firstNonEmpty(items []string, fallback string) string {
	for _, item := range items {
		if s := strings.TrimSpace(item); s != "" {
			return strings.TrimRight(s, "/")
		}
	}
	return fallback
}

func nonEmpty(v, fallback string) string {
	if s := strings.TrimSpace(v); s != "" {
		return s
	}
	return fallback
}
