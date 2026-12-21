package agent

import (
	"strings"
	"testing"
)

func TestValidateWindowsSafePathAndShims(t *testing.T) {
	bad := []string{
		"",
		"CON",
		"dir/nul.txt",
		"sub/COM1",
		"sub/LPT9.log",
		"secret.txt:hiddenstream",
		"trailing. ",
		"trailing.",
		`\\server\share\file`,
		`C:\Windows\System32`,
		"../escape",
		"a/b\x00c",
	}
	for _, p := range bad {
		if err := ValidateWindowsSafePath(p); err == nil {
			t.Errorf("expected ValidateWindowsSafePath(%q) to fail", p)
		}
	}
	good := []string{
		"src/main.go",
		"web/src/components/Console.tsx",
		"docs/console.md",
	}
	for _, p := range good {
		if err := ValidateWindowsSafePath(p); err != nil {
			t.Errorf("expected ValidateWindowsSafePath(%q) to pass, got %v", p, err)
		}
	}
	if !IsUnsafeWindowsShim("pnpm.cmd") || !IsUnsafeWindowsShim("tool.BAT") || !IsUnsafeWindowsShim("run.ps1") {
		t.Fatal("expected shell shims to be flagged unsafe")
	}
	if IsUnsafeWindowsShim("go.exe") || IsUnsafeWindowsShim("pytest") {
		t.Fatal("native binaries must not be flagged as unsafe shims")
	}
}

func TestMacOSSeatbeltProfileAndWindowsEnvSanitization(t *testing.T) {
	prof := BuildMacOSSeatbeltProfile("/work/repo", "/tmp/graft", "/Users/alice")
	for _, want := range []string{
		"(deny default)",
		"(deny network*)",
		`(allow file-read* file-write* (subpath "/work/repo"))`,
		`(allow file-read* file-write* (subpath "/tmp/graft"))`,
		`(deny file-read* (subpath "/Users/alice/.ssh"))`,
		`(deny file-read* (subpath "/Users/alice/Library/Keychains"))`,
	} {
		if !strings.Contains(prof, want) {
			t.Errorf("seatbelt profile missing %q:\n%s", want, prof)
		}
	}

	env := SanitizedWindowsEnv([]string{
		`PATH=C:\Windows\System32`,
		"GITHUB_TOKEN=ghp_secret",
		"AWS_SECRET_ACCESS_KEY=supersecret",
		"GRAFT_AGENT_TOKEN=gagt1_secret",
		`SYSTEMROOT=C:\Windows`,
	}, `H:\ws`, `H:\tmp`)
	joined := strings.Join(env, "\n")
	for _, forbidden := range []string{"GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "GRAFT_AGENT_TOKEN", "ghp_secret"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("sanitized env leaked %q", forbidden)
		}
	}
	for _, required := range []string{`PATH=C:\Windows\System32`, `TEMP=H:\tmp`, "GOPROXY=off", "npm_config_offline=true"} {
		if !strings.Contains(joined, required) {
			t.Errorf("sanitized env missing %q", required)
		}
	}
}
