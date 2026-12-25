//go:build linux

package devenv

import (
	"context"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/sandbox"
)

// TestHelperPrewarmNetBridge acts as the in-container TCP->UDS netbridge when invoked
// by TestRealBwrapPrewarmUnshareNetSSRFProxy with `-test.run=^TestHelperPrewarmNetBridge$ -- --uds <sock> -- <cmd...>`.
func TestHelperPrewarmNetBridge(t *testing.T) {
	args := flag.Args()
	if len(args) < 4 || args[0] != "--uds" {
		return
	}
	udsPath := args[1]
	sepIdx := -1
	for i := 2; i < len(args); i++ {
		if args[i] == "--" {
			sepIdx = i
			break
		}
	}
	if sepIdx < 0 || sepIdx+1 >= len(args) {
		os.Exit(2)
	}
	if err := sandbox.RunLocalTCPToUDSBridge(context.Background(), udsPath, args[sepIdx+1:]); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		os.Exit(1)
	}
	os.Exit(0)
}

func TestRealBwrapPrewarmUnshareNetSSRFProxy(t *testing.T) {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap not installed")
	}
	if out, pErr := exec.Command(bwrapPath, "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "/bin/true").CombinedOutput(); pErr != nil {
		t.Skipf("bwrap --unshare-net unavailable: %v (%s)", pErr, strings.TrimSpace(string(out)))
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 required for in-sandbox HTTP probe")
	}

	// Host-side LocalAPI sentinel listening on host 127.0.0.1.
	hostLocalAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("HOST_LOCAL_API_SECRET"))
	}))
	defer hostLocalAPI.Close()

	mgr, err := NewManager(Config{
		DataDir:             t.TempDir(),
		NetBridgeBinary:     os.Args[0],
		NetBridgePrefixArgs: []string{"-test.run=^TestHelperPrewarmNetBridge$", "--"},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ws := t.TempDir()

	// Inside bwrap --unshare-net + UDS SSRFProxy:
	// 1. Direct socket to host 127.0.0.1:<port> MUST fail (isolated netns).
	// 2. Proxied HTTP request via HTTP_PROXY to host 127.0.0.1:<port> and 169.254.169.254 MUST return 403 Forbidden.
	pyProbe := `
import os, sys, urllib.request, urllib.error

host_url = sys.argv[1]
proxy = os.environ.get("HTTP_PROXY", "")
assert proxy.startswith("http://127.0.0.1:"), f"missing HTTP_PROXY: {proxy!r}"

# 1. Direct request bypassing proxy must fail because host 127.0.0.1 is unreachable in --unshare-net.
no_proxy = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    no_proxy.open(host_url, timeout=2)
    raise AssertionError("direct connection to host LocalAPI unexpectedly succeeded")
except Exception:
    pass

# 2. Proxied request to host LocalAPI and cloud IMDS must return 403 from host SSRFProxy.
for target in (host_url, "http://169.254.169.254/latest/meta-data/"):
    try:
        urllib.request.urlopen(target, timeout=3)
        raise AssertionError(f"SSRF target unexpectedly succeeded: {target}")
    except urllib.error.HTTPError as e:
        assert e.code == 403, f"expected 403 for {target}, got {e.code}"
print("PREWARM_SSRF_ISOLATION_OK")
`
	res := mgr.runPrewarmCommand(context.Background(), "python", ws, ws, []string{"PATH=/usr/bin:/bin"}, "/usr/bin/python3", "-c", pyProbe, hostLocalAPI.URL+"/local/v1/status")
	if res.Status != "ok" || !strings.Contains(res.Message, "PREWARM_SSRF_ISOLATION_OK") {
		t.Fatalf("expected PREWARM_SSRF_ISOLATION_OK, got status=%s msg=%q", res.Status, res.Message)
	}
}
