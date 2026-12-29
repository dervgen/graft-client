package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigStripsUTF8BOM(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	payload := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"console_url":"https://graft.somlab.top","allow_unsandboxed_exec":true}`)...)
	if err := os.WriteFile(cfgPath, payload, 0o600); err != nil {
		t.Fatalf("write BOM config: %v", err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig with UTF-8 BOM failed: %v", err)
	}
	if cfg.ConsoleURL != "https://graft.somlab.top" || !cfg.AllowUnsandboxed {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
}
