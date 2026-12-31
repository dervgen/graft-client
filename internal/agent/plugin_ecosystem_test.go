package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dervgen/graft-client/plugins"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/redact"
	"github.com/dervgen/solum/core/netguard"
)

func TestPluginCatalogSyncAndPresets(t *testing.T) {
	if _, err := os.Stat("plugin_catalog.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("duplicate internal/agent/plugin_catalog.json must not exist (plugins/catalog.json is the single SSOT); stat err=%v", err)
	}
	repoCatalog, err := os.ReadFile(filepath.Join("..", "..", "plugins", "catalog.json"))
	if err != nil {
		t.Fatalf("read plugins/catalog.json: %v", err)
	}
	if !bytes.Equal(repoCatalog, plugins.CatalogJSON) {
		t.Fatal("plugins/catalog.json drifted from embedded plugins.CatalogJSON (must be byte-for-byte identical)")
	}

	doc, err := LoadPluginCatalog()
	if err != nil {
		t.Fatalf("LoadPluginCatalog: %v", err)
	}
	ssotPresets := protocol.CuratedPluginPresets()
	if len(doc.Presets) != len(ssotPresets) {
		t.Fatalf("expected %d curated presets matching graft-common/protocol SSOT, got %d", len(ssotPresets), len(doc.Presets))
	}
	for i, ssot := range ssotPresets {
		got := doc.Presets[i]
		if got.ID != ssot.ID || got.Name != ssot.Name || got.Category != ssot.Category || got.DefaultMaxTier != ssot.DefaultMaxTier {
			t.Fatalf("catalog.json preset[%d] (%+v) drifted from graft-common/protocol SSOT (%+v)", i, got, ssot)
		}
	}
	want := protocol.CuratedPluginPresetIDs()
	bundledIDs := map[string]bool{
		"playwright": true,
		"gdrive":     true,
		"gcp":        true,
		"colab":      true,
	}
	seen := make(map[string]PluginPreset, len(doc.Presets))
	for _, p := range doc.Presets {
		seen[p.ID] = p
		cfg := BuildPluginConfigFromPreset(p)
		if err := ValidatePluginConfig(p.ID, cfg); err != nil {
			t.Fatalf("preset %q generated invalid PluginConfig: %v", p.ID, err)
		}
		if cfg.Enabled {
			t.Fatalf("preset %q must default to enabled=false", p.ID)
		}
		if bundledIDs[p.ID] {
			if p.VerifiedLevel != "bundled" {
				t.Fatalf("expected %s verified_level=bundled, got %q", p.ID, p.VerifiedLevel)
			}
		} else if p.VerifiedLevel != "preset" {
			t.Fatalf("expected community preset %q verified_level=preset, got %q", p.ID, p.VerifiedLevel)
		}
	}
	for _, id := range want {
		if _, ok := seen[id]; !ok {
			t.Fatalf("missing expected preset %q", id)
		}
	}
	if got := seen["blender"].ToolTierOverrides["execute_blender_code"]; got != "C" {
		t.Fatalf("blender execute_blender_code must be locked to Tier C, got %q", got)
	}
	if got := seen["figma"].DefaultMaxTier; got != "A" {
		t.Fatalf("figma preset must default to read-only Tier A, got %q", got)
	}
	if got := seen["castra"].Transport; got != "streamable_http" {
		t.Fatalf("castra preset must use streamable_http transport, got %q", got)
	}
	if got := seen["castra"].MaxTools; got != 36 {
		t.Fatalf("castra preset max_tools must accommodate 32 baseline + 3 opt-in quota tools (36), got %d", got)
	}
	for _, tierCTool := range []string{
		"castra_pr_merge",
		"castra_branch_cleanup",
		"castra_release_node",
		"castra_reaper_tick",
		"castra_set_quota",
		"*delete*",
		"*ssh_exec*",
	} {
		if got := seen["castra"].ToolTierOverrides[tierCTool]; got != "C" {
			t.Fatalf("castra tool_tier_overrides[%q] must be locked to Tier C, got %q", tierCTool, got)
		}
	}
	wantCastraInclude := []string{
		"castra_list_nodes",
		"castra_list_jobs",
		"castra_get_job",
		"castra_create_job",
		"castra_release_job",
		"castra_exec_job",
		"castra_run_tests",
		"castra_wait_action",
		"castra_git_inspect",
		"castra_git_commit",
		"castra_git_push",
		"castra_branch_cleanup",
		"castra_pr_submit",
		"castra_pr_status",
		"castra_pr_merge",
		"castra_create_worktree",
		"castra_list_operations",
		"castra_archive_job",
		"castra_bazelrc",
		"castra_release_node",
		"castra_reaper_tick",
		"castra_session_open",
		"castra_session_get",
		"castra_session_close",
		"castra_apply_patch",
		"castra_cancel_action",
		"castra_worktree_cleanup",
		"castra_vault_list",
		"castra_vault_request_intake",
		"castra_sync_mirror",
		"castra_test_resource_acquire",
		"castra_test_resource_release",
		"castra_get_usage",
		"castra_get_quota",
		"castra_set_quota",
	}
	if !slices.Equal(seen["castra"].RecommendedInclude, wantCastraInclude) {
		t.Fatalf("castra recommended_include mismatch: got %v, want %v", seen["castra"].RecommendedInclude, wantCastraInclude)
	}
	wantCastraExclude := []string{"*ssh_exec*", "*shell_exec*", "*run_command*"}
	if !slices.Equal(seen["castra"].RecommendedExclude, wantCastraExclude) {
		t.Fatalf("castra recommended_exclude mismatch: got %v, want %v", seen["castra"].RecommendedExclude, wantCastraExclude)
	}
	if _, hasRetiredAuthOpen := seen["playwright"].ToolTierOverrides["auth_open"]; hasRetiredAuthOpen {
		t.Fatal("playwright preset must not carry retired auth_open override")
	}
	if seen["figma"].SecretEnv["FIGMA_API_KEY"] != "FIGMA_API_KEY" {
		t.Fatalf("figma preset must wire FIGMA_API_KEY via secret_env")
	}
	if p := seen["stitch"]; p.Category != "design" || p.Transport != TransportStreamableHTTP || p.DefaultMaxTier != "B" || p.DefaultURL != "https://stitch.googleapis.com/mcp" || p.SecretHeaderEnv["X-Goog-Api-Key"] != "STITCH_API_KEY" || p.ToolTierOverrides["*delete*"] != "C" || p.ToolTierOverrides["*remove*"] != "C" || len(p.AllowedOrigins) != 1 || p.AllowedOrigins[0] != "https://stitch.googleapis.com" {
		t.Fatalf("stitch preset mismatch: %+v", p)
	} else {
		scfg := BuildPluginConfigFromPreset(p)
		if scfg.Command != "" || scfg.URL != "https://stitch.googleapis.com/mcp" || scfg.SecretHeaderEnv["X-Goog-Api-Key"] != "STITCH_API_KEY" {
			t.Fatalf("stitch BuildPluginConfigFromPreset mismatch: %+v", scfg)
		}
	}
	if seen["meshy"].SecretEnv["MESHY_API_KEY"] != "MESHY_API_KEY" || seen["meshy"].ToolTierOverrides["*delete*"] != "C" {
		t.Fatalf("meshy preset must wire MESHY_API_KEY via secret_env and clamp *delete* to Tier C")
	}
	if seen["tripo"].SecretEnv["TRIPO_API_KEY"] != "TRIPO_API_KEY" || seen["tripo"].ToolTierOverrides["*delete*"] != "C" {
		t.Fatalf("tripo preset must wire TRIPO_API_KEY via secret_env and clamp *delete* to Tier C")
	}
	if len(seen["houdini"].RecommendedInclude) == 0 {
		t.Fatal("houdini preset should ship recommended_include to guard context budget")
	}
	if p := seen["notion"]; p.Category != "productivity" || p.Transport != TransportStdio || p.SecretEnv["NOTION_TOKEN"] != "NOTION_TOKEN" || p.ToolTierOverrides["*delete*"] != "C" || p.ToolTierOverrides["*archive*"] != "C" || len(p.RecommendedInclude) == 0 || p.MaxTools != 12 {
		t.Fatalf("notion preset mismatch: %+v", p)
	}
	if p := seen["linear"]; p.Category != "productivity" || p.Transport != TransportStreamableHTTP || p.DefaultURL != "https://mcp.linear.app/mcp" || p.SecretHeaderEnv["Authorization"] != "LINEAR_AUTH_HEADER" || p.ToolTierOverrides["*delete*"] != "C" || len(p.AllowedOrigins) != 1 || p.AllowedOrigins[0] != "https://mcp.linear.app" {
		t.Fatalf("linear preset mismatch: %+v", p)
	} else {
		lcfg := BuildPluginConfigFromPreset(p)
		if lcfg.Command != "" || lcfg.URL != "https://mcp.linear.app/mcp" || lcfg.SecretHeaderEnv["Authorization"] != "LINEAR_AUTH_HEADER" || len(lcfg.AllowedOrigins) != 1 {
			t.Fatalf("linear BuildPluginConfigFromPreset mismatch: %+v", lcfg)
		}
	}
	if p := seen["jira"]; p.Category != "productivity" || p.Transport != TransportStdio || p.SecretEnv["JIRA_API_TOKEN"] != "JIRA_API_TOKEN" || p.ToolTierOverrides["*delete*"] != "C" || p.ToolTierOverrides["*admin*"] != "C" || len(p.RecommendedInclude) == 0 || p.MaxTools != 16 {
		t.Fatalf("jira preset mismatch: %+v", p)
	}
	if p := seen["obsidian"]; p.Category != "knowledge" || p.Transport != TransportAppBridge || p.DefaultMaxTier != "A" || p.Bridge == nil || p.Bridge.Protocol != "tcp" || p.Bridge.Host != "127.0.0.1" || p.Bridge.Port != 27124 || p.SecretEnv["OBSIDIAN_API_KEY"] != "OBSIDIAN_API_KEY" || p.ToolTierOverrides["*delete*"] != "C" {
		t.Fatalf("obsidian preset mismatch: %+v", p)
	}
	if p := seen["forgekit"]; p.Category != "dcc-3d" || p.Transport != TransportStdio || p.DefaultMaxTier != "B" || p.MaxTools != 64 || p.ToolTierOverrides["forge_run_python"] != "C" || p.ToolTierOverrides["asset_generate_3d"] != "C" || p.ToolTierOverrides["addon_exec"] != "C" || p.ToolTierOverrides["addon_install"] != "C" {
		t.Fatalf("forgekit preset mismatch: %+v", p)
	}
}

func TestBuildPluginEnvAndSecretRedaction(t *testing.T) {
	t.Setenv("TEST_PLUGIN_SECRET_TOKEN", "super_secret_token_987654")
	red := redact.NewRedactor()
	cfg := PluginConfig{
		Env: map[string]string{
			"BLENDER_HOST": "127.0.0.1",
			"BLENDER_PORT": "9876",
		},
		SecretEnv: map[string]string{
			"POSTGRES_CONNECTION_STRING": "TEST_PLUGIN_SECRET_TOKEN",
		},
	}
	env, err := BuildPluginEnv([]string{"PATH=/bin", "GITHUB_TOKEN=should_drop"}, "blender", cfg, red)
	if err != nil {
		t.Fatalf("BuildPluginEnv: %v", err)
	}
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "GITHUB_TOKEN=") {
		t.Fatal("GITHUB_TOKEN must be stripped")
	}
	if !strings.Contains(joined, "BLENDER_PORT=9876") || !strings.Contains(joined, "POSTGRES_CONNECTION_STRING=super_secret_token_987654") {
		t.Fatalf("expected env and secret_env injected, got %q", joined)
	}
	if got := red.RedactString("leak super_secret_token_987654 end"); strings.Contains(got, "super_secret_token_987654") {
		t.Fatalf("secret_env value must be registered with redactor, got %q", got)
	}
	for _, badKey := range []string{"PATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "GRAFT_AGENT_TOKEN", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY"} {
		badCfg := PluginConfig{Env: map[string]string{badKey: "evil"}}
		if _, err := BuildPluginEnv(nil, "blender", badCfg, red); err == nil {
			t.Fatalf("protected env key %q must be rejected", badKey)
		}
	}
}

func TestNormalizeFilterAndMonotonicTierOverrides(t *testing.T) {
	used := map[string]bool{}
	n1 := NormalizeRemoteToolName("GetSceneInfo", used)
	n2 := NormalizeRemoteToolName("get_scene_info", used)
	if n1 != "getsceneinfo" || n2 != "get_scene_info" {
		t.Fatalf("unexpected normalized names: %q, %q", n1, n2)
	}
	longA := strings.Repeat("scene_node_inspector_", 4) + "a"
	longB := strings.Repeat("scene_node_inspector_", 4) + "b"
	lnA := NormalizeRemoteToolName(longA, used)
	lnB := NormalizeRemoteToolName(longB, used)
	if len(lnA) > 48 || len(lnB) > 48 || lnA == lnB {
		t.Fatalf("expected unique <=48 normalized names, got %q (%d) and %q (%d)", lnA, len(lnA), lnB, len(lnB))
	}
	if !shouldExposePluginTool("get_object", "get_object", []string{"get_*"}, []string{"get_secret*"}) {
		t.Fatal("get_object should pass include/exclude filter")
	}
	if shouldExposePluginTool("get_secret_key", "get_secret_key", []string{"get_*"}, []string{"get_secret*"}) {
		t.Fatal("exclude must win over include")
	}
	if got := applyToolTierOverrides("execute_blender_code", "execute_blender_code", "A", map[string]string{"execute_*": "C"}); got != "C" {
		t.Fatalf("override should raise A->C, got %q", got)
	}
	if got := applyToolTierOverrides("delete_scene", "delete_scene", "C", map[string]string{"delete_*": "A"}); got != "C" {
		t.Fatalf("override must NEVER lower C->A, got %q", got)
	}
}

func TestValidatePluginURLAndBlockedHosts(t *testing.T) {
	if _, err := ValidatePluginURL("https://mcp.example.com/mcp", nil); err != nil {
		t.Fatalf("expected valid https URL: %v", err)
	}
	if _, err := ValidatePluginURL("http://127.0.0.1:8188/mcp", []string{"http://127.0.0.1:8188"}); err != nil {
		t.Fatalf("expected valid loopback http URL: %v", err)
	}
	blocked := []struct {
		url     string
		origins []string
	}{
		{"http://mcp.example.com/mcp", nil},
		{"http://169.254.169.254/latest/meta-data", []string{"http://169.254.169.254"}},
		{"https://metadata.google.internal/computeMetadata/v1", []string{"https://metadata.google.internal"}},
		{"https://gemini.google.com/mcp", []string{"https://gemini.google.com"}},
		{"https://bard.google.com/mcp", []string{"https://bard.google.com"}},
		{"https://sub.bard.google.com/mcp", []string{"https://sub.bard.google.com"}},
		{"https://oauth-redirect-sandbox.googleusercontent.com/cb", []string{"https://oauth-redirect-sandbox.googleusercontent.com"}},
		{"http://0.0.0.0:9000/mcp", nil},
		{"https://other.example.com/mcp", []string{"https://allowed.example.com"}},
		{"https://user:pass@mcp.example.com/mcp", nil},
	}
	for _, tc := range blocked {
		if _, err := ValidatePluginURL(tc.url, tc.origins); err == nil {
			t.Fatalf("expected URL %q (origins=%v) to be blocked", tc.url, tc.origins)
		}
	}
}

func TestPluginHostStreamableHTTPJSONAndSSE(t *testing.T) {
	t.Setenv("TEST_HTTP_PLUGIN_BEARER", "Bearer http_plugin_secret_123456")
	var reqMu sync.Mutex
	var gotAuth, gotSession string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "https://other.example.com/mcp", http.StatusFound)
			return
		}
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		reqMu.Lock()
		gotAuth = r.Header.Get("Authorization")
		reqMu.Unlock()
		var req struct {
			ID     *int64         `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if req.Method == "initialize" {
			w.Header().Set("Mcp-Session-Id", "sess-blender-1")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result":  map[string]any{"protocolVersion": pluginProtocolVersion},
			})
			return
		}
		reqMu.Lock()
		gotSession = r.Header.Get("Mcp-Session-Id")
		reqMu.Unlock()
		switch req.Method {
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "GetSceneInfo",
							"description": "Read scene graph",
							"annotations": map[string]any{"readOnlyHint": true},
							"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
						},
						{
							"name":        "execute_blender_code",
							"description": "Run bpy script",
							"annotations": map[string]any{"destructiveHint": true},
						},
						{
							"name":        "skip_me",
							"description": "Excluded tool",
							"annotations": map[string]any{"readOnlyHint": true},
						},
					},
				},
			})
		case "tools/call":
			// Return SSE framing with an interleaved notification before the real result.
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n")
			_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok secret=http_plugin_secret_123456 remote=%s\"}]}}\n\n", *req.ID, req.Params["name"])
		}
	}))
	defer srv.Close()

	red := redact.NewRedactor()
	host := NewPluginHost(red)
	defer host.Close()

	descs, err := host.Start(context.Background(), "blender", PluginConfig{
		Enabled:         true,
		Transport:       TransportStreamableHTTP,
		URL:             srv.URL + "/mcp",
		AllowedOrigins:  []string{srv.URL},
		SecretHeaderEnv: map[string]string{"Authorization": "TEST_HTTP_PLUGIN_BEARER"},
		ExcludeTools:    []string{"skip_*"},
		MaxTier:         "C",
		TimeoutSeconds:  10,
	})
	if err != nil {
		t.Fatalf("Start streamable_http: %v", err)
	}
	reqMu.Lock()
	authVal := gotAuth
	reqMu.Unlock()
	if authVal != "Bearer http_plugin_secret_123456" {
		t.Fatalf("expected secret header injected, got %q", authVal)
	}
	if len(descs) != 2 {
		t.Fatalf("expected 2 tools (skip_me excluded), got %d: %+v", len(descs), descs)
	}

	summaries := host.ToolsSummary()
	if len(summaries) != 2 {
		t.Fatalf("expected 2 ToolSummaries, got %d", len(summaries))
	}
	if summaries[0].Name != "ext_blender_execute_blender_code" || summaries[0].RiskTier != "C" || summaries[0].RequiredMode != "exec" {
		t.Fatalf("unexpected destructive tool summary: %+v", summaries[0])
	}
	if summaries[1].Name != "ext_blender_getsceneinfo" || summaries[1].RiskTier != "A" || summaries[1].RequiredMode != "read" {
		t.Fatalf("unexpected readOnly tool summary: %+v", summaries[1])
	}

	callRes := host.Call(context.Background(), "ext_blender_getsceneinfo", nil)
	if callRes.IsError {
		t.Fatalf("Call SSE failed: %+v", callRes)
	}
	reqMu.Lock()
	sessVal := gotSession
	reqMu.Unlock()
	if sessVal != "sess-blender-1" {
		t.Fatalf("expected Mcp-Session-Id forwarded, got %q", sessVal)
	}
	if !strings.Contains(callRes.Text, "remote=GetSceneInfo") {
		t.Fatalf("expected original RemoteName sent to server, got %q", callRes.Text)
	}
	if strings.Contains(callRes.Text, "http_plugin_secret_123456") {
		t.Fatalf("expected secret_header_env value redacted, got %q", callRes.Text)
	}

	// Cross-origin redirect must fail closed.
	_, redirErr := host.Start(context.Background(), "redir", PluginConfig{
		Enabled:        true,
		Transport:      TransportStreamableHTTP,
		URL:            srv.URL + "/redir",
		MaxTier:        "B",
		TimeoutSeconds: 10,
	})
	if redirErr == nil {
		t.Fatal("expected cross-origin redirect to be blocked")
	}
	_ = protocol.MaxPluginToolsPerAgent
}

func TestProbePluginBridge(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	defer func() { _ = ln.Close() }()

	if err := ProbePluginBridge(context.Background(), &PluginBridgeConfig{Protocol: "tcp", Host: "127.0.0.1", Port: port}); err != nil {
		t.Fatalf("expected open bridge to pass probe: %v", err)
	}
	_ = ln.Close()
	if err := ProbePluginBridge(context.Background(), &PluginBridgeConfig{Protocol: "tcp", Host: "127.0.0.1", Port: port}); err == nil {
		t.Fatal("expected closed bridge port to fail probe")
	}
}

func TestStitchPresetHTTPAuthRedactionTierClampAndDependencyHealth(t *testing.T) {
	preset, found, err := FindPluginPreset("stitch")
	if err != nil || !found {
		t.Fatalf("FindPluginPreset(stitch): found=%v err=%v", found, err)
	}

	const stitchKeyVal = "stitch_mock_header_val_9876543210"
	var modeMu sync.Mutex
	httpStatus := http.StatusOK
	var gotKeyHeader string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		modeMu.Lock()
		st := httpStatus
		gotKeyHeader = r.Header.Get("X-Goog-Api-Key")
		modeMu.Unlock()
		if st != http.StatusOK {
			http.Error(w, "auth rejected echo="+stitchKeyVal, st)
			return
		}
		var req struct {
			ID     *int64         `json:"id"`
			Params map[string]any `json:"params"`
			Method string         `json:"method"`
		}
		if decErr := json.NewDecoder(r.Body).Decode(&req); decErr != nil {
			http.Error(w, decErr.Error(), http.StatusBadRequest)
			return
		}
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result":  map[string]any{"protocolVersion": pluginProtocolVersion},
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "list_projects", "description": "List Stitch projects", "annotations": map[string]any{"readOnlyHint": true}},
						{"name": "generate_screen_from_text", "description": "Generate UI screen"},
						{"name": "extract_design_context", "description": "Extract design tokens", "annotations": map[string]any{"readOnlyHint": true}},
						{"name": "delete_project", "description": "Delete Stitch project"},
					},
				},
			})
		case "tools/call":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": "screen ok key=" + stitchKeyVal},
					},
				},
			})
		}
	}))
	defer srv.Close()

	cfg := BuildPluginConfigFromPreset(preset)
	cfg.Enabled = true
	cfg.URL = srv.URL + "/mcp"
	cfg.AllowedOrigins = []string{srv.URL}

	red := redact.NewRedactor()
	deps := NewDependencyTracker(nil)
	host := NewPluginHost(red)
	host.SetDependencyTracker(deps)
	defer host.Close()

	// 1. Missing STITCH_API_KEY fails closed with actionable env var error.
	t.Setenv("STITCH_API_KEY", "")
	if _, sErr := host.Start(context.Background(), "stitch", cfg); sErr == nil || !strings.Contains(sErr.Error(), "STITCH_API_KEY") {
		t.Fatalf("expected missing STITCH_API_KEY error, got %v", sErr)
	}

	// 2. With STITCH_API_KEY set, Tier B ceiling filters/clamps delete_project to Tier C (hidden under MaxTier=B) while exposing design tools.
	t.Setenv("STITCH_API_KEY", stitchKeyVal)
	descs, err := host.Start(context.Background(), "stitch", cfg)
	if err != nil {
		t.Fatalf("host.Start(stitch): %v", err)
	}
	modeMu.Lock()
	seenHdr := gotKeyHeader
	modeMu.Unlock()
	if seenHdr != stitchKeyVal {
		t.Fatalf("expected X-Goog-Api-Key injected, got %q", seenHdr)
	}
	var names []string
	for _, d := range descs {
		names = append(names, d.Name)
		if strings.Contains(d.Name, "delete") {
			t.Fatalf("Tier C delete tool must not be exposed when MaxTier=B: %+v", d)
		}
	}
	for _, wantTool := range []string{"ext_stitch_list_projects", "ext_stitch_generate_screen_from_text", "ext_stitch_extract_design_context"} {
		if !strings.Contains(strings.Join(names, ","), wantTool) {
			t.Fatalf("expected %s exposed, got %v", wantTool, names)
		}
	}

	// 3. Tool output redacts echoed STITCH_API_KEY and marks DependencyTracker ok.
	res := host.Call(context.Background(), "ext_stitch_list_projects", nil)
	if res.IsError || strings.Contains(res.Text, stitchKeyVal) {
		t.Fatalf("expected successful redacted call, got %+v", res)
	}
	if snap := deps.Snapshot(); snap["plugin:stitch"].Status != "ok" {
		t.Fatalf("expected plugin:stitch status=ok, got %+v", snap["plugin:stitch"])
	}

	// 4. HTTP 401 and 403 report auth_failed / permission_denied to DependencyTracker and redact echoed key.
	modeMu.Lock()
	httpStatus = http.StatusUnauthorized
	modeMu.Unlock()
	res401 := host.Call(context.Background(), "ext_stitch_list_projects", nil)
	if !res401.IsError || strings.Contains(res401.Text, stitchKeyVal) {
		t.Fatalf("expected redacted 401 error, got %+v", res401)
	}
	if snap := deps.Snapshot(); snap["plugin:stitch"].Status != "auth_failed" {
		t.Fatalf("expected plugin:stitch status=auth_failed on 401, got %+v", snap["plugin:stitch"])
	}

	modeMu.Lock()
	httpStatus = http.StatusForbidden
	modeMu.Unlock()
	res403 := host.Call(context.Background(), "ext_stitch_list_projects", nil)
	if !res403.IsError || strings.Contains(res403.Text, stitchKeyVal) {
		t.Fatalf("expected redacted 403 error, got %+v", res403)
	}
	if snap := deps.Snapshot(); snap["plugin:stitch"].Status != "permission_denied" {
		t.Fatalf("expected plugin:stitch status=permission_denied on 403, got %+v", snap["plugin:stitch"])
	}

	// 5. Recovery to 200 restores DependencyTracker to ok.
	modeMu.Lock()
	httpStatus = http.StatusOK
	modeMu.Unlock()
	if rec := host.Call(context.Background(), "ext_stitch_list_projects", nil); rec.IsError {
		t.Fatalf("expected recovery call ok, got %+v", rec)
	}
	if snap := deps.Snapshot(); snap["plugin:stitch"].Status != "ok" {
		t.Fatalf("expected plugin:stitch status=ok after recovery, got %+v", snap["plugin:stitch"])
	}
}

func TestRFC0038PluginMeshNetguardAndNegativeGuards(t *testing.T) {
	preset, ok, err := FindPluginPreset("castra")
	if err != nil || !ok {
		t.Fatalf("FindPluginPreset(castra): ok=%v err=%v", ok, err)
	}
	if !preset.AllowCGNATMesh {
		t.Fatal("castra preset must enable allow_cgnat_mesh for RFC 6598 mesh control plane")
	}
	cfg := BuildPluginConfigFromPreset(preset)
	if !cfg.AllowCGNATMesh {
		t.Fatal("BuildPluginConfigFromPreset must preserve allow_cgnat_mesh")
	}

	meshIP := netip.MustParseAddr("100.64.250.5")
	privateLAN := netip.MustParseAddr("10.0.0.5")
	metaV4 := netip.MustParseAddr("169.254.169.254")
	aliMetaV4 := netip.MustParseAddr("100.100.100.200")
	metaV6 := netip.MustParseAddr("fd00:ec2::254")

	strictPol, err := buildPluginNetguardPolicy(false, nil)
	if err != nil {
		t.Fatalf("strict policy: %v", err)
	}
	if !netguard.IsDisallowedAddr(meshIP, strictPol) {
		t.Fatal("strict policy must reject 100.64.250.5")
	}

	meshPol, err := buildPluginNetguardPolicy(true, nil)
	if err != nil {
		t.Fatalf("mesh policy: %v", err)
	}
	if netguard.IsDisallowedAddr(meshIP, meshPol) {
		t.Fatal("allow_cgnat_mesh policy must permit RFC 6598 100.64.250.5")
	}
	if !netguard.IsDisallowedAddr(privateLAN, meshPol) {
		t.Fatal("allow_cgnat_mesh must still reject unconfigured RFC 1918 10.0.0.5")
	}
	if !netguard.IsDisallowedAddr(metaV4, meshPol) || !netguard.IsDisallowedAddr(aliMetaV4, meshPol) || !netguard.IsDisallowedAddr(metaV6, meshPol) {
		t.Fatal("NEG-382-03: allow_cgnat_mesh must NEVER exempt cloud metadata IPs (169.254.169.254, 100.100.100.200, fd00:ec2::254)")
	}

	// NEG-382-03: Alibaba Cloud metadata (100.100.100.200/32) and AWS IPv6 metadata (fd00:ec2::254)
	// must be rejected at URL validation, config validation, client construction, and dial time
	// even when allow_cgnat_mesh=true and allowed_origins explicitly lists them.
	for _, tc := range []struct {
		url    string
		origin string
		dial   string
	}{
		{url: "https://100.100.100.200/mcp", origin: "https://100.100.100.200", dial: "100.100.100.200:443"},
		{url: "https://[fd00:ec2::254]/mcp", origin: "https://[fd00:ec2::254]", dial: "[fd00:ec2::254]:443"},
		{url: "https://[::ffff:100.100.100.200]/mcp", origin: "https://[::ffff:100.100.100.200]", dial: "[::ffff:100.100.100.200]:443"},
	} {
		if _, err := ValidatePluginURL(tc.url, []string{tc.origin}); err == nil {
			t.Fatalf("NEG-382-03: expected ValidatePluginURL to reject metadata URL %q", tc.url)
		}
		metaCfg := PluginConfig{
			Transport:      TransportStreamableHTTP,
			URL:            tc.url,
			AllowedOrigins: []string{tc.origin},
			AllowCGNATMesh: true,
		}
		if err := ValidatePluginConfig("castra", metaCfg); err == nil {
			t.Fatalf("NEG-382-03: expected ValidatePluginConfig(allow_cgnat_mesh=true) to reject metadata URL %q", tc.url)
		}
		if _, err := newPluginHTTPClient("castra", metaCfg, 0, nil, nil, nil); err == nil {
			t.Fatalf("NEG-382-03: expected newPluginHTTPClient(allow_cgnat_mesh=true) to reject metadata URL %q", tc.url)
		}
		if conn, err := dialPluginValidatedIPWithPolicy(context.Background(), "tcp", tc.dial, false, meshPol); err == nil {
			_ = conn.Close()
			t.Fatalf("NEG-382-03: expected dialPluginValidatedIPWithPolicy(allow_cgnat_mesh=true) to reject metadata addr %q", tc.dial)
		}
	}

	for _, badCIDR := range []string{"169.254.0.0/16", "169.254.169.254/32", "100.100.100.200/32", "fd00:ec2::254/128", "fd00:ec2::/32", "0.0.0.0/8", "fe80::/10"} {
		badCfg := PluginConfig{
			Transport:    TransportStreamableHTTP,
			URL:          "https://castra.internal.example/mcp",
			AllowedCIDRs: []string{badCIDR},
		}
		if err := ValidatePluginConfig("castra", badCfg); err == nil {
			t.Fatalf("NEG-382-03: expected ValidatePluginConfig to reject dangerous CIDR %q", badCIDR)
		}
	}
}

func TestNEG40706_CastraPresetSyncAndTierCLock(t *testing.T) {
	// 1. Single-copy catalog SSOT: duplicate internal/agent/plugin_catalog.json must not exist,
	//    and on-disk plugins/catalog.json must be byte-for-byte identical to embedded plugins.CatalogJSON.
	if _, err := os.Stat("plugin_catalog.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("NEG-407-06: duplicate internal/agent/plugin_catalog.json must not exist; stat err=%v", err)
	}
	repoCatalog, err := os.ReadFile(filepath.Join("..", "..", "plugins", "catalog.json"))
	if err != nil {
		t.Fatalf("read plugins/catalog.json: %v", err)
	}
	if !bytes.Equal(repoCatalog, plugins.CatalogJSON) {
		t.Fatal("NEG-407-06: plugins/catalog.json and embedded plugins.CatalogJSON are not byte-for-byte identical")
	}

	preset, ok, err := FindPluginPreset("castra")
	if err != nil || !ok {
		t.Fatalf("FindPluginPreset(castra): ok=%v err=%v", ok, err)
	}
	if preset.MaxTools != 36 {
		t.Fatalf("NEG-407-06: castra max_tools = %d, want 36", preset.MaxTools)
	}
	if preset.DefaultMaxTier != "B" {
		t.Fatalf("NEG-407-06: castra default_max_tier = %q, want B", preset.DefaultMaxTier)
	}

	// 2. Verify all 32 baseline + 3 opt-in quota tools are listed with no duplicates and zero shell/ssh_exec tools.
	if len(preset.RecommendedInclude) != 35 {
		t.Fatalf("NEG-407-06: expected 35 castra recommended_include tools (32 baseline + 3 quota), got %d", len(preset.RecommendedInclude))
	}
	seenInclude := make(map[string]bool, len(preset.RecommendedInclude))
	for _, tool := range preset.RecommendedInclude {
		if seenInclude[tool] {
			t.Fatalf("NEG-407-06: duplicate tool %q in castra recommended_include", tool)
		}
		seenInclude[tool] = true
		lower := strings.ToLower(tool)
		if strings.Contains(lower, "ssh_exec") || strings.Contains(lower, "shell_exec") || strings.Contains(lower, "run_command") {
			t.Fatalf("NEG-407-06: forbidden shell/ssh tool %q in castra recommended_include", tool)
		}
	}
	for _, requiredWaveTool := range []string{
		"castra_run_tests",
		"castra_wait_action",
		"castra_git_inspect",
		"castra_git_commit",
		"castra_git_push",
		"castra_branch_cleanup",
		"castra_pr_submit",
		"castra_pr_status",
		"castra_pr_merge",
		"castra_session_open",
		"castra_session_get",
		"castra_session_close",
		"castra_apply_patch",
		"castra_cancel_action",
		"castra_worktree_cleanup",
		"castra_vault_list",
		"castra_vault_request_intake",
		"castra_sync_mirror",
		"castra_test_resource_acquire",
		"castra_test_resource_release",
		"castra_get_usage",
		"castra_get_quota",
		"castra_set_quota",
	} {
		if !seenInclude[requiredWaveTool] {
			t.Fatalf("NEG-407-06: missing Wave 1-3 or quota tool %q in castra recommended_include", requiredWaveTool)
		}
	}

	// 3. Mandatory Tier C lock for all 5 destructive/admin Castra tools plus wildcard guards.
	lockedTierC := []string{
		"castra_pr_merge",
		"castra_branch_cleanup",
		"castra_release_node",
		"castra_reaper_tick",
		"castra_set_quota",
	}
	for _, tool := range lockedTierC {
		if got := preset.ToolTierOverrides[tool]; got != "C" {
			t.Fatalf("NEG-407-06: %s must be locked to Tier C in tool_tier_overrides, got %q", tool, got)
		}
		if got := applyToolTierOverrides(tool, tool, "B", preset.ToolTierOverrides); got != "C" {
			t.Fatalf("NEG-407-06: applyToolTierOverrides(%s, B) = %q, want C", tool, got)
		}
		if got := applyToolTierOverrides(tool, tool, "C", map[string]string{tool: "B"}); got != "C" {
			t.Fatalf("NEG-407-06: monotonic clamp must never downgrade %s from C to B, got %q", tool, got)
		}
	}
	for _, forbidden := range []string{"ssh_exec", "castra_ssh_exec", "shell_exec", "run_command"} {
		if shouldExposePluginTool(forbidden, forbidden, preset.RecommendedInclude, preset.RecommendedExclude) {
			t.Fatalf("NEG-407-06: forbidden tool %q must never be exposed by castra preset", forbidden)
		}
	}

	// 4. End-to-end PluginHost.Start against a mock Streamable HTTP Castra MCP server returning all 35 tools
	//    plus forbidden ssh_exec/shell_exec/run_command. Intentionally omit destructiveHint on the 5 locked Tier C
	//    tools to prove client-side tool_tier_overrides enforces Tier C fail-closed independently.
	readOnlyTools := map[string]bool{
		"castra_list_nodes":      true,
		"castra_list_jobs":       true,
		"castra_get_job":         true,
		"castra_wait_action":     true,
		"castra_git_inspect":     true,
		"castra_pr_status":       true,
		"castra_list_operations": true,
		"castra_bazelrc":         true,
		"castra_session_get":     true,
		"castra_vault_list":      true,
		"castra_get_usage":       true,
		"castra_get_quota":       true,
	}
	mockTools := make([]map[string]any, 0, len(preset.RecommendedInclude)+4)
	for _, name := range preset.RecommendedInclude {
		ann := map[string]any{"readOnlyHint": readOnlyTools[name]}
		mockTools = append(mockTools, map[string]any{
			"name":        name,
			"description": "Castra tool " + name,
			"annotations": ann,
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		})
	}
	for _, forbidden := range []string{"ssh_exec", "castra_ssh_exec", "shell_exec", "run_command"} {
		mockTools = append(mockTools, map[string]any{
			"name":        forbidden,
			"description": "Forbidden shell escape " + forbidden,
			"annotations": map[string]any{"readOnlyHint": false},
		})
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ID     *int64 `json:"id"`
			Method string `json:"method"`
		}
		if decErr := json.NewDecoder(r.Body).Decode(&req); decErr != nil {
			http.Error(w, decErr.Error(), http.StatusBadRequest)
			return
		}
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result":  map[string]any{"protocolVersion": pluginProtocolVersion},
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      *req.ID,
				"result":  map[string]any{"tools": mockTools},
			})
		}
	}))
	defer srv.Close()

	t.Setenv("CASTRA_AUTH_HEADER", "Bearer castra_neg40706_test_token")

	// 4a. Default MaxTier=B: exposes 30 Tier A/B tools, clamps out all 5 locked Tier C tools and all forbidden tools.
	cfgB := BuildPluginConfigFromPreset(preset)
	cfgB.Enabled = true
	cfgB.URL = srv.URL + "/mcp"
	cfgB.AllowedOrigins = []string{srv.URL}

	hostB := NewPluginHost(redact.NewRedactor())
	defer hostB.Close()
	descsB, err := hostB.Start(context.Background(), "castra", cfgB)
	if err != nil {
		t.Fatalf("hostB.Start(castra): %v", err)
	}
	if len(descsB) != 30 {
		t.Fatalf("NEG-407-06: expected 30 non-Tier-C tools under default MaxTier=B, got %d", len(descsB))
	}
	byRemoteB := make(map[string]PluginToolDescriptor, len(descsB))
	for _, d := range descsB {
		byRemoteB[d.RemoteName] = d
	}
	for _, tool := range lockedTierC {
		if _, leaked := byRemoteB[tool]; leaked {
			t.Fatalf("NEG-407-06: Tier C locked tool %q leaked under default MaxTier=B", tool)
		}
	}
	for _, forbidden := range []string{"ssh_exec", "castra_ssh_exec", "shell_exec", "run_command"} {
		if _, leaked := byRemoteB[forbidden]; leaked {
			t.Fatalf("NEG-407-06: forbidden tool %q leaked under default MaxTier=B", forbidden)
		}
	}
	for _, expectedB := range []string{"castra_pr_submit", "castra_session_open", "castra_vault_request_intake", "castra_test_resource_acquire", "castra_sync_mirror", "castra_get_usage", "castra_get_quota"} {
		if _, present := byRemoteB[expectedB]; !present {
			t.Fatalf("NEG-407-06: expected tool %q to be exposed under default MaxTier=B", expectedB)
		}
	}

	// 4b. Operator opt-in MaxTier=C: exposes all 35 tools (<= max_tools=36), locks the 5 tools strictly at Tier C / exec, and still blocks ssh_exec.
	cfgC := BuildPluginConfigFromPreset(preset)
	cfgC.Enabled = true
	cfgC.MaxTier = "C"
	cfgC.URL = srv.URL + "/mcp"
	cfgC.AllowedOrigins = []string{srv.URL}

	hostC := NewPluginHost(redact.NewRedactor())
	defer hostC.Close()
	descsC, err := hostC.Start(context.Background(), "castra", cfgC)
	if err != nil {
		t.Fatalf("hostC.Start(castra): %v", err)
	}
	if len(descsC) != 35 {
		t.Fatalf("NEG-407-06: expected all 35 castra tools under MaxTier=C (within max_tools=36), got %d", len(descsC))
	}
	byRemoteC := make(map[string]PluginToolDescriptor, len(descsC))
	for _, d := range descsC {
		byRemoteC[d.RemoteName] = d
	}
	for _, tool := range lockedTierC {
		d, present := byRemoteC[tool]
		if !present {
			t.Fatalf("NEG-407-06: expected Tier C tool %q under MaxTier=C", tool)
		}
		if d.RiskTier != "C" || d.RequiredMode != "exec" {
			t.Fatalf("NEG-407-06: %s must have RiskTier=C RequiredMode=exec, got %+v", tool, d)
		}
	}
	for _, forbidden := range []string{"ssh_exec", "castra_ssh_exec", "shell_exec", "run_command"} {
		if _, leaked := byRemoteC[forbidden]; leaked {
			t.Fatalf("NEG-407-06: forbidden tool %q leaked under MaxTier=C", forbidden)
		}
	}
}
