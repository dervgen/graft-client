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

func TestLoadConfigLiftsLegacyUndersizedTmpfsMB(t *testing.T) {
	tmp := t.TempDir()
	cases := []struct {
		name    string
		rawJSON string
		wantMB  int
	}{
		{
			name:    "legacy_512_lifted_to_10240",
			rawJSON: `{"resources":{"tmpfs_mb":512}}`,
			wantMB:  DefaultTmpfsMB,
		},
		{
			name:    "legacy_1024_lifted_to_10240",
			rawJSON: `{"resources":{"tmpfs_mb":1024}}`,
			wantMB:  DefaultTmpfsMB,
		},
		{
			name:    "explicit_zero_auto_preserved",
			rawJSON: `{"resources":{"tmpfs_mb":0}}`,
			wantMB:  0,
		},
		{
			name:    "boundary_2048_preserved",
			rawJSON: `{"resources":{"tmpfs_mb":2048}}`,
			wantMB:  2048,
		},
		{
			name:    "explicit_4096_preserved",
			rawJSON: `{"resources":{"tmpfs_mb":4096}}`,
			wantMB:  4096,
		},
		{
			name:    "omitted_defaults_to_10240",
			rawJSON: `{"resources":{"max_memory_mb":4096}}`,
			wantMB:  DefaultTmpfsMB,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(tmp, tc.name+".json")
			if err := os.WriteFile(cfgPath, []byte(tc.rawJSON), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			loaded, err := LoadConfig(cfgPath)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if loaded.Resources.TmpfsMB != tc.wantMB {
				t.Fatalf("LoadConfig(%s) TmpfsMB = %d, want %d", tc.rawJSON, loaded.Resources.TmpfsMB, tc.wantMB)
			}
		})
	}
}
