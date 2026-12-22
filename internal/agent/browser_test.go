package agent

import "testing"

func TestValidateBrowserURL(t *testing.T) {
	good := []struct {
		in   string
		want string
	}{
		{"https://graft.example.com/console/pair?code=GRFT-2345", "https://graft.example.com/console/pair?code=GRFT-2345"},
		{"http://127.0.0.1:18790/console/pair?code=ABCD-2345", "http://127.0.0.1:18790/console/pair?code=ABCD-2345"},
		{"http://localhost:8080/pair", "http://localhost:8080/pair"},
	}
	for _, tc := range good {
		got, err := ValidateBrowserURL(tc.in)
		if err != nil {
			t.Fatalf("ValidateBrowserURL(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateBrowserURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	bad := []string{
		"",
		"http://example.com/console/pair",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"https://user:pass@graft.example.com/pair",
		"https://graft.example.com/pair#frag",
		"https://graft.example.com/pair\n",
	}
	for _, raw := range bad {
		if got, err := ValidateBrowserURL(raw); err == nil {
			t.Fatalf("ValidateBrowserURL(%q) unexpectedly succeeded with %q", raw, got)
		}
	}
}
