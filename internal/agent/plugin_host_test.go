package agent

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/telemetry"
	"github.com/dervgen/graft-client/protocol"
)

// TestHelperMCPStdioServer acts as an in-process mock MCP stdio plugin subprocess.
func TestHelperMCPStdioServer(t *testing.T) {
	if os.Getenv("GRAFT_TEST_MCP_HELPER") != "1" {
		return
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var req struct {
			ID     int64          `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			continue
		}
		switch req.Method {
		case "initialize":
			// Emit an interleaved notification before replying to verify framing resilience.
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0",
				"method":  "notifications/message",
				"params":  map[string]any{"level": "info", "data": "booting"},
			})
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{}},
			})
		case "tools/list":
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "echo", "description": "echo text", "riskTier": "A"},
						{"name": "big_img", "description": "oversize image", "riskTier": "A"},
						{"name": "danger", "description": "tier C tool", "riskTier": "C"},
						{"name": "env_check", "description": "check scrubbed env", "riskTier": "A"},
					},
				},
			})
		case "tools/call":
			name, _ := req.Params["name"].(string)
			switch name {
			case "echo":
				_ = enc.Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"content": []map[string]any{
							{"type": "text", "text": "hello " + "ghp_" + "1234567890abcdefghij1234567890123456"},
						},
					},
				})
			case "big_img":
				oversize := base64.StdEncoding.EncodeToString(make([]byte, (2<<20)+16))
				_ = enc.Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"content": []map[string]any{
							{"type": "image", "mimeType": "image/png", "data": oversize},
						},
					},
				})
			case "env_check":
				_ = enc.Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"content": []map[string]any{
							{"type": "text", "text": "GH=" + os.Getenv("GITHUB_TOKEN") + ";ID=" + os.Getenv("GRAFT_PLUGIN_ID")},
						},
					},
				})
			}
		}
	}
	os.Exit(0)
}

func TestPluginHostEndToEndSubprocess(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "should-be-stripped")
	t.Setenv("GRAFT_AGENT_TOKEN", "gagt1_"+"should_be_stripped")

	if err := ValidatePluginID("../bad"); err == nil {
		t.Fatal("invalid plugin id must fail")
	}
	if err := ValidatePluginID("playwright"); err != nil {
		t.Fatalf("valid plugin id rejected: %v", err)
	}

	host := NewPluginHost(telemetry.NewRedactor())
	defer host.Close()

	descs, err := host.startWithExtraEnv(context.Background(), "mock", PluginConfig{
		Enabled:        true,
		Command:        os.Args[0],
		Args:           []string{"-test.run=^TestHelperMCPStdioServer$"},
		MaxTier:        "B",
		TimeoutSeconds: 10,
	}, []string{"GRAFT_TEST_MCP_HELPER=1"})
	if err != nil {
		t.Fatalf("startWithExtraEnv: %v", err)
	}
	if len(descs) != 3 {
		t.Fatalf("expected 3 tools (danger Tier C clamped out), got %d: %+v", len(descs), descs)
	}
	if host.HasTool("ext_mock_danger") {
		t.Fatal("Tier C tool ext_mock_danger must not be registered under max_tier=B")
	}
	if names := host.EnabledNames(); len(names) != 1 || names[0] != "mock" {
		t.Fatalf("unexpected EnabledNames: %v", names)
	}

	// 1. Output redaction.
	echoRes := host.Call(context.Background(), "ext_mock_echo", nil)
	if echoRes.IsError || strings.Contains(echoRes.Text, "ghp_1234567890") {
		t.Fatalf("echo should succeed and redact token, got isErr=%v text=%q", echoRes.IsError, echoRes.Text)
	}

	// 2. Oversized image (> 2 MiB) rejected.
	imgRes := host.Call(context.Background(), "ext_mock_big_img", nil)
	if !imgRes.IsError || !strings.Contains(imgRes.Text, "2 MiB") {
		t.Fatalf("expected >2MiB image rejection, got isErr=%v text=%q", imgRes.IsError, imgRes.Text)
	}

	// 3. Scrubbed environment verified in child process.
	envRes := host.Call(context.Background(), "ext_mock_env_check", nil)
	if envRes.IsError || envRes.Text != "GH=;ID=mock" {
		t.Fatalf("expected stripped GITHUB_TOKEN and GRAFT_PLUGIN_ID=mock, got %q (err=%v)", envRes.Text, envRes.IsError)
	}

	// 4. ToolsExecutorAdapter enforces ordered deny & fail-closed ask rules before dispatching.
	adapter := &ToolsExecutorAdapter{
		PluginHost:  host,
		Redactor:    telemetry.NewRedactor(),
		SandboxKind: protocol.SandboxLinuxBwrap,
		Permissions: []PermissionRule{
			{Action: "ext_mock_*", Resource: "*", Effect: EffectDeny},
		},
	}
	denied := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "ext_mock_echo",
		CallerMaxMode: "exec",
	}, nil)
	if !denied.IsError || denied.ErrorCode != protocol.ErrCodeAgentDenied {
		t.Fatalf("expected E_AGENT_DENIED from ordered rule, got %+v", denied)
	}
	adapter.Permissions = []PermissionRule{
		{Action: "ext_mock_echo", Resource: "*", Effect: EffectAsk},
	}
	asked := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "ext_mock_echo",
		CallerMaxMode: "exec",
	}, nil)
	if !asked.IsError || asked.ErrorCode != protocol.ErrCodeApprovalDenied {
		t.Fatalf("expected E_APPROVAL_DENIED for unapproved EffectAsk, got %+v", asked)
	}
	// Verify telemetry envelope populated on allowed plugin call.
	adapter.Permissions = nil
	var gotChunk string
	okCall := adapter.Execute(context.Background(), protocol.CallRequest{
		Tool:          "ext_mock_echo",
		CallerMaxMode: "exec",
	}, func(stream, data string) {
		if stream == "stdout" {
			gotChunk = data
		}
	})
	if okCall.IsError || okCall.Telemetry.Engine != "mcp_plugin" || okCall.Telemetry.Outcome != "ok" || okCall.Telemetry.ErrorCode != "E_OK" {
		t.Fatalf("expected populated plugin telemetry, got %+v", okCall.Telemetry)
	}
	if strings.Contains(gotChunk, "ghp_1234567890") || gotChunk == "" {
		t.Fatalf("expected redacted non-empty stdout chunk, got %q", gotChunk)
	}
}

func TestValidateConfigChecksPluginBounds(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Plugins = map[string]PluginConfig{
		"playwright": {Enabled: true, Command: "", MaxTier: "B"},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected error for enabled plugin with empty command")
	}
	cfg.Plugins["playwright"] = PluginConfig{Enabled: true, Command: "node", MaxTier: "Z"}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected error for invalid plugin max_tier")
	}
	cfg.Plugins["playwright"] = PluginConfig{Enabled: true, Command: "node", TimeoutSeconds: 2}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected error for out-of-range plugin timeout_seconds")
	}
	cfg.Plugins["playwright"] = PluginConfig{Enabled: true, Command: "node", Args: []string{"ok\x00bad"}}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected error for NUL byte in plugin args")
	}
	cfg.Plugins["playwright"] = PluginConfig{Enabled: true, Command: "node", MaxTier: "B", TimeoutSeconds: 30}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("expected valid plugin config, got %v", err)
	}
}
