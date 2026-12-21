package telemetry

import (
	"strings"
	"testing"
)

func TestRedactor_ScrubsGraftTokensCookiesAndRemoteVaultKeys(t *testing.T) {
	t.Parallel()

	r := NewRedactor()
	sample := "tok=grft1.eyJzdWIiOiJ1MSJ9.abcdef0123456789 " +
		"ref=grftr1_0123456789abcdef0123456789abcdef " +
		"auth=code_0123456789abcdef0123456789abcdef " +
		"rdt=rdt_0123456789abcdef0123456789abcdef " +
		"Cookie: graft_oidc_sess=s1234567890; graft_oidc_tx=t9876543210 " +
		"adc=ya29.a0AfH6SMBx1234567890 rt=1//0eAbCdEfGhIjKlMnOpQr"
	redacted := r.RedactString(sample)
	for _, secret := range []string{
		"eyJzdWIiOiJ1MSJ9",
		"0123456789abcdef0123456789abcdef",
		"s1234567890",
		"t9876543210",
		"a0AfH6SMBx1234567890",
		"0eAbCdEfGhIjKlMnOpQr",
	} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("expected secret %q redacted from %q", secret, redacted)
		}
	}

	for _, key := range []string{"private_key_pem", "credentials_json", "cookie_secret", "key_encryption_key", "master_key", "ticket"} {
		if !IsSensitiveKey(key) {
			t.Fatalf("expected IsSensitiveKey(%q) == true", key)
		}
	}

	if got := NormalizeRoute("/gemini-dev", "/gemini-dev/api/v1/ssh-targets/ubuntu_dev2/verify"); got != "/api/v1/ssh-targets/{id}/verify" {
		t.Fatalf("NormalizeRoute ssh verify = %q", got)
	}
	if got := NormalizeRoute("/gemini-dev", "/gemini-dev/api/v1/colab-leases/cl_1234"); got != "/api/v1/colab-leases/{id}" {
		t.Fatalf("NormalizeRoute colab lease = %q", got)
	}
}
