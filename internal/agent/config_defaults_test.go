package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultConfigEnablesSSHAndColabWithExplicitOptOut(t *testing.T) {
	def := DefaultConfig()
	if !def.Capabilities.AllowSSH || !def.Capabilities.AllowColab {
		t.Fatalf("expected DefaultConfig() to enable AllowSSH and AllowColab, got ssh=%v colab=%v",
			def.Capabilities.AllowSSH, def.Capabilities.AllowColab)
	}

	tmp := t.TempDir()
	omittedPath := filepath.Join(tmp, "omitted.json")
	if err := os.WriteFile(omittedPath, []byte(`{"console_url":"https://console.example.com","agent_name":"box","max_mode":"exec"}`), 0o600); err != nil {
		t.Fatalf("write omitted config: %v", err)
	}
	loadedOmitted, err := LoadConfig(omittedPath)
	if err != nil {
		t.Fatalf("LoadConfig(omitted): %v", err)
	}
	if !loadedOmitted.Capabilities.AllowSSH || !loadedOmitted.Capabilities.AllowColab {
		t.Fatalf("expected omitted allow_ssh/allow_colab to default true, got ssh=%v colab=%v",
			loadedOmitted.Capabilities.AllowSSH, loadedOmitted.Capabilities.AllowColab)
	}

	optOutPath := filepath.Join(tmp, "optout.json")
	if err := os.WriteFile(optOutPath, []byte(`{"capabilities":{"allow_ssh":false,"allow_colab":false}}`), 0o600); err != nil {
		t.Fatalf("write opt-out config: %v", err)
	}
	loadedOptOut, err := LoadConfig(optOutPath)
	if err != nil {
		t.Fatalf("LoadConfig(optout): %v", err)
	}
	if loadedOptOut.Capabilities.AllowSSH || loadedOptOut.Capabilities.AllowColab {
		t.Fatalf("expected explicit allow_ssh=false and allow_colab=false to be preserved, got ssh=%v colab=%v",
			loadedOptOut.Capabilities.AllowSSH, loadedOptOut.Capabilities.AllowColab)
	}
}
