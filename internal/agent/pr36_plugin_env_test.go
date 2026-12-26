package agent

import (
	"path/filepath"
	"testing"

	"github.com/dervgen/graft-common/protocol"
)

func TestPluginHostUsesConfigspecProtectedEnvKeys(t *testing.T) {
	blocked := []string{
		"PYTHONPATH",
		"NODE_EXTRA_CA_CERTS",
		"BASH_ENV",
		"GIT_SSH_COMMAND",
		"HTTP_PROXY",
		"HTTPS_PROXY",
		"KUBECONFIG",
		"NPM_TOKEN",
		"RUSTC_WRAPPER",
		"JAVA_TOOL_OPTIONS",
	}
	for _, k := range blocked {
		cfg := PluginConfig{
			Enabled: true,
			Command: "node",
			Env:     map[string]string{k: "evil"},
		}
		if err := ValidatePluginConfig("demo", cfg); err == nil {
			t.Fatalf("expected ValidatePluginConfig to reject protected env key %q", k)
		}
		if _, err := BuildPluginEnv(nil, "demo", cfg, nil); err == nil {
			t.Fatalf("expected BuildPluginEnv to reject protected env key %q", k)
		}
	}

	// Protected hostKey in secret_env and secret_header_env must be rejected.
	for _, hostKey := range []string{"GRAFT_AGENT_TOKEN", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "NPM_TOKEN", "KUBECONFIG"} {
		t.Setenv(hostKey, "secret-value-12345678")
		secCfg := PluginConfig{
			Enabled:   true,
			Command:   "node",
			SecretEnv: map[string]string{"MY_APP_KEY": hostKey},
		}
		if err := ValidatePluginConfig("demo", secCfg); err == nil {
			t.Fatalf("expected ValidatePluginConfig to reject protected secret_env hostKey %q", hostKey)
		}
		if _, err := BuildPluginEnv(nil, "demo", secCfg, nil); err == nil {
			t.Fatalf("expected BuildPluginEnv to reject protected secret_env hostKey %q", hostKey)
		}

		hdrCfg := PluginConfig{
			Enabled:         true,
			Transport:       TransportStreamableHTTP,
			URL:             "https://mcp.example.com/mcp",
			SecretHeaderEnv: map[string]string{"X-Api-Key": hostKey},
		}
		if err := ValidatePluginConfig("demo", hdrCfg); err == nil {
			t.Fatalf("expected ValidatePluginConfig to reject protected secret_header_env hostKey %q", hostKey)
		}
	}
}

func TestRemoteConfigExplicitTier1CapBlocksCloudAutoApproveTier2(t *testing.T) {
	one := 1
	cfg := DefaultConfig()
	cfg.MaxMode = "read"
	cfg.Capabilities.AllowRemoteConfig = true
	cfg.RemoteConfigMaxAutoTier = &one
	ev := protocol.ConfigSyncEvent{
		Revision:         1,
		AutoApproveTier2: true,
		Patch: map[string]any{
			"max_mode": "exec",
		},
	}
	_, ack := ApplyRemoteConfigSync(filepath.Join(t.TempDir(), "agent.json"), cfg, 0, ev, true)
	if ack.Status != "rejected" || ack.ErrorCode != "E_CONFIG_PROPOSAL_REQUIRED" {
		t.Fatalf("expected explicit local remote_config_max_auto_tier=1 to block cloud AutoApproveTier2, got %+v", ack)
	}
}
