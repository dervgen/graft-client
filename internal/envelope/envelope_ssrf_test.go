package envelope

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIsDisallowedDialIPComprehensive(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"100.127.255.254",
		"192.0.0.1",
		"198.18.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"0.0.0.0",
		"::1",
		"fe80::1",
		"fc00::1",
		"fd00:ec2::254",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:100.64.0.6",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::1",
	}
	for _, raw := range blocked {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("failed to parse test IP %q", raw)
		}
		if !IsDisallowedDialIP(ip) {
			t.Errorf("expected %s to be blocked by IsDisallowedDialIP", raw)
		}
	}

	allowed := []string{"1.1.1.1", "8.8.8.8", "140.82.121.6", "2606:4700:4700::1111"}
	for _, raw := range allowed {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("failed to parse public test IP %q", raw)
		}
		if IsDisallowedDialIP(ip) {
			t.Errorf("expected public IP %s to be allowed", raw)
		}
	}
}

func TestNewSafeHTTPClientDisablesProxyAndRedirects(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")

	cli := NewSafeHTTPClient(2 * time.Second)
	if tr, ok := cli.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatalf("expected *http.Transport with nil Proxy, got %T", cli.Transport)
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/start", nil)
	if err := cli.CheckRedirect(req, []*http.Request{req}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected http.ErrUseLastResponse from CheckRedirect, got %v", err)
	}
}

func TestOpenEnvelopeRejectsTamperedCiphertext(t *testing.T) {
	key, err := DecodeMasterKey("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := SealEnvelope(key, "domain-a", []byte("secret-payload"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := OpenEnvelope(key, "domain-a", tampered); err == nil {
		t.Fatal("expected OpenEnvelope to reject tampered ciphertext")
	}
}
