package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	solummcp "github.com/dervgen/solum/mcp"
	"github.com/dervgen/solum/mcp/client"
	"github.com/dervgen/solum/mcp/mcptest"
)

// TestForgeKitPathA_CatalogPresetAndListChangedLiveRefresh verifies PLAN-0327 ForgeKit Path A:
//  1. plugins/catalog.json exposes the forgekit preset with Core-12 budget (max_tools == 64).
//  2. Streamable HTTP plugin client advertises protocol 2026-01-26 and watches live SSE
//     notifications/tools/list_changed when ForgeKit activates domain profiles.
//  3. Dynamic tool catalog refreshes within the 64-tool ceiling and invokes remote tools.
func TestForgeKitPathA_CatalogPresetAndListChangedLiveRefresh(t *testing.T) {
	// 1. Verify catalog.json forgekit preset max_tools == 64
	rawCatalog, err := os.ReadFile(filepath.Join("..", "..", "plugins", "catalog.json"))
	if err != nil {
		t.Fatalf("read plugins/catalog.json: %v", err)
	}
	var cat struct {
		Presets []struct {
			ID       string `json:"id"`
			MaxTools int    `json:"max_tools"`
		} `json:"presets"`
	}
	if err := json.Unmarshal(rawCatalog, &cat); err != nil {
		t.Fatalf("decode catalog.json: %v", err)
	}
	foundForgeKit := false
	for _, p := range cat.Presets {
		if p.ID == "forgekit" {
			foundForgeKit = true
			if p.MaxTools != 64 {
				t.Fatalf("forgekit preset max_tools = %d, want 64 (Core-12 ceiling)", p.MaxTools)
			}
		}
	}
	if !foundForgeKit {
		t.Fatal("forgekit preset missing from plugins/catalog.json")
	}

	if pluginProtocolVersion != solummcp.ProtocolVersion20260126 {
		t.Fatalf("pluginProtocolVersion = %q, want %q", pluginProtocolVersion, solummcp.ProtocolVersion20260126)
	}

	// 2. Stand up a mock ForgeKit Streamable HTTP MCP server with SSE list_changed support
	mockForge := mcptest.NewMockServer([]solummcp.Tool{
		{Name: "forge_describe_self", Description: "Inspect ForgeKit catalog"},
		{Name: "forge_inspect_document", Description: "Inspect live 3D scene"},
	}, nil, false)
	defer mockForge.Close()

	cli, err := client.NewHTTPClient(client.HTTPOptions{
		EndpointURL:       mockForge.EndpointURL(),
		ClientName:        "graft-agent-forgekit-path-a",
		ClientVersion:     "1.12.0",
		ProtocolVersion:   pluginProtocolVersion,
		AllowLoopbackHTTP: true,
		MaxTools:          64,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	defer func() { _ = cli.Close(ctx) }()

	initial, err := cli.ListTools(ctx)
	if err != nil || len(initial) != 2 {
		t.Fatalf("initial ListTools failed: len=%d err=%v", len(initial), err)
	}
	if cli.NegotiatedProtocolVersion() != solummcp.ProtocolVersion20260126 {
		t.Fatalf("negotiated protocol = %q, want 2026-01-26", cli.NegotiatedProtocolVersion())
	}

	// 3. Watch SSE notifications/tools/list_changed and activate a ForgeKit domain profile
	watchCtx, watchCancel := context.WithCancel(ctx)
	defer watchCancel()
	var sawUpdated atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cli.WatchNotifications(watchCtx, func(updated []solummcp.Tool) {
			if len(updated) == 3 {
				sawUpdated.Add(1)
				watchCancel()
			}
		})
	}()

	time.Sleep(100 * time.Millisecond)
	mockForge.SetTools([]solummcp.Tool{
		{Name: "forge_describe_self", Description: "Inspect ForgeKit catalog"},
		{Name: "forge_inspect_document", Description: "Inspect live 3D scene"},
		{Name: "mesh_extrude", Description: "Modeling profile tool"},
	})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ForgeKit notifications/tools/list_changed push")
	}
	if sawUpdated.Load() != 1 {
		t.Fatalf("expected 1 list_changed update, got %d", sawUpdated.Load())
	}

	// 4. Invoke dynamically activated tool
	res, rpcErr := cli.CallTool(ctx, "mesh_extrude", map[string]any{"distance": 0.5})
	if rpcErr != nil || res == nil {
		t.Fatalf("CallTool mesh_extrude failed: res=%v err=%+v", res, rpcErr)
	}
}
