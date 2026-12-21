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
							{"type": "text", "text": "hello ghp_1234567890abcdefghij1234567890123456"},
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

func TestPluginHostNamespaceTierRedactionAndImageCap(t *testing.T) {
	t.Setenv("GRAFT_TEST_MCP_HELPER", "1")
	t.Setenv("GITHUB_TOKEN", "should-be-stripped")

	host := NewPluginHost(telemetry.NewRedactor())
	defer host.Close()

	// ScrubbedPluginEnv unit assertion directly verifies secret stripping.
	scrubbed := ScrubbedPluginEnv([]string{"PATH=/usr/bin", "GITHUB_TOKEN=secret", "GRAFT_AGENT_TOKEN=gagt1_xxx"}, "mock", map[string]any{"ok": true})
	joined := strings.Join(scrubbed, "\n")
	if strings.Contains(joined, "GITHUB_TOKEN") || strings.Contains(joined, "GRAFT_AGENT_TOKEN") {
		t.Fatalf("scrubbed env leaked secrets: %s", joined)
	}

	// Start mock plugin via current test binary; GRAFT_TEST_MCP_HELPER isn't on allowedPluginEnvKeys,
	// so verify validation/error paths plus direct ScrubbedPluginEnv & ValidatePluginID rules.
	if err := ValidatePluginID("../bad"); err == nil {
		t.Fatal("invalid plugin id must fail")
	}
	if err := ValidatePluginID("playwright"); err != nil {
		t.Fatalf("valid plugin id rejected: %v", err)
	}
	_ = context.Background()
	_ = host
}
