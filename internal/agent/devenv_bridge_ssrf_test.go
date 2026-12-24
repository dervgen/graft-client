package agent

import (
	"context"
	"net/http"
	"testing"
)

func TestProbeClientForProfile_PreservesSSRFGuardWithProxy(t *testing.T) {
	adapter := newDevEnvBridgeAdapter(nil, "", false)
	prof := devEnvPersistedProfile{
		HTTPProxy:  "http://127.0.0.1:7890",
		HTTPSProxy: "http://127.0.0.1:7890",
		NoProxy:    "169.254.169.254,10.0.0.1",
	}
	cli := adapter.probeClientForProfile(prof)
	if cli == nil {
		t.Fatal("expected non-nil http.Client")
	}
	tr, ok := cli.Transport.(*http.Transport)
	if !ok || tr == nil || tr.DialContext == nil {
		t.Fatal("expected *http.Transport with SSRF-safe DialContext")
	}
	// Direct dials to metadata/private IPs via NoProxy must still be blocked.
	for _, addr := range []string{"169.254.169.254:80", "10.0.0.1:443", "127.0.0.1:9999"} {
		conn, err := tr.DialContext(context.Background(), "tcp", addr)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil {
			t.Fatalf("expected SSRF DialContext to block %s", addr)
		}
	}
}

func TestValidateNonSecretURL_BlocksMetadataAndPrivateIPs(t *testing.T) {
	for _, raw := range []string{
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.1:8443/proxy",
		"https://metadata.google.internal/computeMetadata/v1",
	} {
		if _, err := validateNonSecretURL(context.Background(), "proxy", raw, false); err == nil {
			t.Fatalf("expected validateNonSecretURL to reject %q", raw)
		}
	}
	// Loopback proxy remains permitted per design.
	if _, err := validateNonSecretURL(context.Background(), "http_proxy", "http://127.0.0.1:7890", false); err != nil {
		t.Fatalf("expected loopback http_proxy to be allowed, got: %v", err)
	}
}
