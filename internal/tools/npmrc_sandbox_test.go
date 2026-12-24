package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectSensitiveSandboxMaskArgsProjectsSanitizedNpmrc(t *testing.T) {
	wsDir := t.TempDir()
	npmrc := strings.Join([]string{
		"node-linker=hoisted",
		"shamefully-hoist=true",
		"auto-install-peers=true",
		"//registry.npmjs.org/:_authToken=npm_SECRET_TOKEN",
		"_password=hunter2",
		"@dervgen:registry=https://registry.npmmirror.com/",
	}, "\n")
	if err := os.WriteFile(filepath.Join(wsDir, ".npmrc"), []byte(npmrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	args, err := collectSensitiveSandboxMaskArgsAt(wsDir, "/work", false)
	if err != nil {
		t.Fatalf("collectSensitiveSandboxMaskArgsAt failed: %v", err)
	}

	var npmrcSrc, envSrc string
	for i := 0; i+2 < len(args); i++ {
		if args[i] == "--ro-bind" {
			switch args[i+2] {
			case "/work/.npmrc":
				npmrcSrc = args[i+1]
			case "/work/.env":
				envSrc = args[i+1]
			}
		}
	}
	if envSrc != "/dev/null" {
		t.Fatalf("/work/.env src = %q, want /dev/null", envSrc)
	}
	if npmrcSrc == "" || npmrcSrc == "/dev/null" {
		t.Fatalf("/work/.npmrc src = %q, want sanitized regular file", npmrcSrc)
	}
	data, err := os.ReadFile(npmrcSrc)
	if err != nil {
		t.Fatalf("read projected .npmrc: %v", err)
	}
	got := string(data)
	if !strings.Contains(got, "node-linker=hoisted") || !strings.Contains(got, "shamefully-hoist=true") {
		t.Fatalf("projected .npmrc missing safe keys: %q", got)
	}
	if strings.Contains(got, "npm_SECRET_TOKEN") || strings.Contains(got, "hunter2") {
		t.Fatalf("projected .npmrc leaked credentials: %q", got)
	}
}
