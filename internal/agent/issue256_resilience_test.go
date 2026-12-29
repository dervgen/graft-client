package agent

import (
	"context"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestScrubbedPluginEnvFallbackHome(t *testing.T) {
	orig := resolvePluginFallbackHomeDir
	resolvePluginFallbackHomeDir = func() string { return "/srv/fallback-home" }
	t.Cleanup(func() { resolvePluginFallbackHomeDir = orig })

	wantKey := "HOME="
	if runtime.GOOS == "windows" {
		wantKey = "USERPROFILE="
	}

	// Missing HOME/USERPROFILE should fall back to resolved OS account home while stripping secrets.
	envMissing := ScrubbedPluginEnv([]string{
		"PATH=/usr/bin",
		"GITHUB_TOKEN=example_secret_value",
		"GRAFT_AGENT_TOKEN=example_agent_value",
	}, "demo", nil)
	if !slices.Contains(envMissing, wantKey+"/srv/fallback-home") {
		t.Fatalf("expected fallback %s/srv/fallback-home, got %v", wantKey, envMissing)
	}
	for _, kv := range envMissing {
		if strings.HasPrefix(kv, "GITHUB_TOKEN=") || strings.HasPrefix(kv, "GRAFT_AGENT_TOKEN=") {
			t.Fatalf("secret leaked into scrubbed env: %q", kv)
		}
	}

	// Empty HOME= should be treated as missing and replaced by fallback.
	envEmpty := ScrubbedPluginEnv([]string{"PATH=/usr/bin", wantKey}, "demo", nil)
	if slices.Contains(envEmpty, wantKey) {
		t.Fatalf("expected empty %q to be dropped, got %v", wantKey, envEmpty)
	}
	if !slices.Contains(envEmpty, wantKey+"/srv/fallback-home") {
		t.Fatalf("expected fallback for empty %q, got %v", wantKey, envEmpty)
	}

	// Explicit non-empty HOME/USERPROFILE in base must be preserved without duplication.
	envExplicit := ScrubbedPluginEnv([]string{"PATH=/usr/bin", wantKey + "/custom/home"}, "demo", nil)
	if !slices.Contains(envExplicit, wantKey+"/custom/home") {
		t.Fatalf("expected explicit %s/custom/home to be preserved, got %v", wantKey, envExplicit)
	}
	if slices.Contains(envExplicit, wantKey+"/srv/fallback-home") {
		t.Fatalf("unexpected fallback appended when explicit value present: %v", envExplicit)
	}
}

func TestRenderSystemdUserUnitIncludesHomeEnv(t *testing.T) {
	unit, err := RenderSystemdUserUnit(ServiceConfig{
		ServiceName: "graft-agent",
		BinaryPath:  "/usr/local/bin/graft-agent",
		ConfigPath:  "/home/dev/.config/graft/agent.json",
		HomeDir:     "/home/dev 100%",
	})
	if err != nil {
		t.Fatalf("RenderSystemdUserUnit failed: %v", err)
	}
	wantEnv := `Environment="HOME=/home/dev 100%%"`
	if !strings.Contains(unit, wantEnv) {
		t.Fatalf("expected %q in rendered systemd unit:\n%s", wantEnv, unit)
	}
}

func TestTruncateTailSnippetPreservesTrailingContextAndUTF8(t *testing.T) {
	startup := "time=2026-12-24T00:00:00Z level=INFO msg=\"daemon LocalAPI ready\" " + strings.Repeat("a", 300)
	crashLine := "\ntime=2026-12-29T15:00:00Z level=ERROR msg=\"fatal panic: café résumé naïve tail\""
	got := truncateTailSnippet([]byte(startup+crashLine), 120)

	if !strings.HasPrefix(got, "...(truncated)") {
		t.Fatalf("expected ...(truncated) prefix, got %q", got)
	}
	if !strings.Contains(got, "fatal panic: café résumé naïve tail") {
		t.Fatalf("expected trailing crash context to be preserved, got %q", got)
	}
	if strings.Contains(got, "daemon LocalAPI ready") {
		t.Fatalf("expected oldest startup line to be truncated away, got %q", got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncated tail is not valid UTF-8: %q", got)
	}

	// Short input must remain untouched.
	short := "short stderr line"
	if gotShort := truncateTailSnippet([]byte("  "+short+"\n"), 120); gotShort != short {
		t.Fatalf("short input altered: got %q want %q", gotShort, short)
	}
}

func TestOpenAuditSQLiteIndependentQuickCheckBudget(t *testing.T) {
	if sqliteQuickCheckTimeout <= sqlitePingTimeout {
		t.Fatalf("expected sqliteQuickCheckTimeout (%s) > sqlitePingTimeout (%s)", sqliteQuickCheckTimeout, sqlitePingTimeout)
	}
	if looksLikeCorruptSQLiteErr(context.DeadlineExceeded) {
		t.Fatal("context.DeadlineExceeded must never be classified as database corruption")
	}

	dbPath := filepath.Join(t.TempDir(), "logs", "agent.db")
	db, err := openAuditSQLite(dbPath)
	if err != nil {
		t.Fatalf("openAuditSQLite failed: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close audit db: %v", err)
	}
}
