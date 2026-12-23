package protocol

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPluginToolNormalizationAndFailClosedTiers(t *testing.T) {
	if !IsPluginToolName("ext_blender_render") || IsPluginToolName("read_file") {
		t.Fatal("IsPluginToolName mismatch")
	}
	for raw, want := range map[string]string{
		"a":       "A",
		" B ":     "B",
		"c":       "C",
		"":        "C",
		"unknown": "C",
	} {
		if got := NormalizePluginRiskTier(raw); got != want {
			t.Fatalf("NormalizePluginRiskTier(%q) = %q, want %q", raw, got, want)
		}
	}

	if got := DefaultPluginRequiredMode("A", true); got != "read" {
		t.Fatalf("DefaultPluginRequiredMode(A,true) = %q, want read", got)
	}
	if got := DefaultPluginRequiredMode("A", false); got != "write" {
		t.Fatalf("DefaultPluginRequiredMode(A,false) = %q, want write", got)
	}
	if got := DefaultPluginRequiredMode("B", true); got != "write" {
		t.Fatalf("DefaultPluginRequiredMode(B,true) = %q, want write", got)
	}
	if got := DefaultPluginRequiredMode("C", true); got != "exec" {
		t.Fatalf("DefaultPluginRequiredMode(C,true) = %q, want exec", got)
	}

	// Lower required_mode cannot weaken risk-tier ceiling.
	if got := NormalizePluginRequiredMode("read", "B", true); got != "write" {
		t.Fatalf("expected B+read clamped to write, got %q", got)
	}
	if got := NormalizePluginRequiredMode("write", "C", false); got != "exec" {
		t.Fatalf("expected C+write clamped to exec, got %q", got)
	}
	if got := NormalizePluginRequiredMode("exec", "A", true); got != "exec" {
		t.Fatalf("expected stricter explicit mode preserved, got %q", got)
	}
	if got := NormalizePluginRequiredMode("bogus", "A", true); got != "read" {
		t.Fatalf("expected bogus mode to fall back to default, got %q", got)
	}
	if pluginModeRank("bogus") != 3 {
		t.Fatalf("expected unknown mode rank to fail closed to 3")
	}
}

func TestValidateAndSanitizePluginToolSummaries(t *testing.T) {
	valid := PluginToolSummary{
		Name:        "ext_sqlite_query",
		Plugin:      "sqlite",
		Description: "Run read-only query",
		RiskTier:    "A",
		ReadOnly:    true,
		InputSchema: map[string]any{"type": "object"},
	}
	if err := ValidatePluginToolSummary(valid); err != nil {
		t.Fatalf("valid plugin tool rejected: %v", err)
	}

	badPlugin := valid
	badPlugin.Plugin = "BAD!"
	if err := ValidatePluginToolSummary(badPlugin); err == nil {
		t.Fatal("expected invalid namespace rejected")
	}
	badName := valid
	badName.Name = "sqlite_query"
	if err := ValidatePluginToolSummary(badName); err == nil {
		t.Fatal("expected invalid tool name rejected")
	}
	mismatch := valid
	mismatch.Name = "ext_other_query"
	if err := ValidatePluginToolSummary(mismatch); err == nil {
		t.Fatal("expected mismatched namespace prefix rejected")
	}
	tooLongDesc := valid
	tooLongDesc.Description = strings.Repeat("d", MaxPluginToolDescriptionBytes+1)
	if err := ValidatePluginToolSummary(tooLongDesc); err == nil {
		t.Fatal("expected oversized description rejected")
	}
	badSchema := valid
	badSchema.InputSchema = map[string]any{"bad": make(chan int)}
	if err := ValidatePluginToolSummary(badSchema); err == nil {
		t.Fatal("expected unmarshalable schema rejected")
	}
	bigSchema := valid
	bigSchema.InputSchema = map[string]any{"pad": strings.Repeat("x", MaxPluginToolSchemaBytes+10)}
	if err := ValidatePluginToolSummary(bigSchema); err == nil {
		t.Fatal("expected oversized schema rejected")
	}

	// SanitizePluginToolSummaries enforces nil on empty, destructive->C, dedup, ANSI strip, UTF-8 safe cut, and caps.
	if got := SanitizePluginToolSummaries(nil); got != nil {
		t.Fatalf("expected nil for empty slice, got %+v", got)
	}
	onlyInvalid := []PluginToolSummary{{Plugin: "BAD", Name: "nope"}}
	if got := SanitizePluginToolSummaries(onlyInvalid); got != nil {
		t.Fatalf("expected nil when all entries filtered, got %+v", got)
	}

	multiDesc := strings.Repeat("界", MaxPluginToolDescriptionBytes) // 3 bytes per rune
	sanitized := SanitizePluginToolSummaries([]PluginToolSummary{
		{
			Name:         "ext_demo_drop",
			Plugin:       "demo",
			Description:  "\x1b[31mDrop\x1b[0m " + multiDesc,
			RiskTier:     "A",
			RequiredMode: "read",
			ReadOnly:     true,
			Destructive:  true,
			InputSchema:  map[string]any{"type": "object"},
		},
		{
			Name:   "ext_demo_drop", // duplicate
			Plugin: "demo",
		},
		{
			Name:   "ext_other_mismatch",
			Plugin: "demo",
		},
		{
			Name:   "bad",
			Plugin: "BAD",
		},
	})
	if len(sanitized) != 1 {
		t.Fatalf("expected 1 sanitized tool, got %d: %+v", len(sanitized), sanitized)
	}
	got := sanitized[0]
	if got.RiskTier != "C" || got.ReadOnly || got.RequiredMode != "exec" {
		t.Fatalf("destructive tool did not fail closed to C/exec: %+v", got)
	}
	if strings.Contains(got.Description, "\x1b") || len(got.Description) > MaxPluginToolDescriptionBytes {
		t.Fatalf("description not sanitized/bounded: len=%d", len(got.Description))
	}
	if truncateUTF8Bytes("abc", 0) != "" || truncateUTF8Bytes("", 10) != "" {
		t.Fatal("truncateUTF8Bytes edge case mismatch")
	}

	// Enforce MaxPluginToolsPerAgent cap.
	var many []PluginToolSummary
	for i := 0; i < MaxPluginToolsPerAgent+10; i++ {
		many = append(many, PluginToolSummary{
			Plugin: "cap",
			Name:   "ext_cap_t" + strings.Repeat("a", i%10) + string(rune('0'+i%10)) + string(rune('a'+(i/10)%26)),
		})
	}
	if capped := SanitizePluginToolSummaries(many); len(capped) != MaxPluginToolsPerAgent {
		t.Fatalf("expected cap %d, got %d", MaxPluginToolsPerAgent, len(capped))
	}
}

func TestWriteSSEJSONAndFlushAndValidatorsEdgeCases(t *testing.T) {
	rec := httptest.NewRecorder()
	if err := WriteSSEJSON(rec, "evt_1", "heartbeat", map[string]any{"ok": true}); err != nil {
		t.Fatalf("WriteSSEJSON: %v", err)
	}
	if !rec.Flushed {
		t.Fatal("expected WriteSSEJSON to flush http.Flusher")
	}
	if !strings.Contains(rec.Body.String(), "id: evt_1\nevent: heartbeat\ndata: {\"ok\":true}\n\n") {
		t.Fatalf("unexpected SSE output: %q", rec.Body.String())
	}
	var buf bytes.Buffer
	if err := WriteSSEJSON(&buf, "1", "bad", make(chan int)); err == nil {
		t.Fatal("expected marshal error")
	}
	if err := WriteSSEJSON(&buf, "bad\nid", "ok", map[string]any{}); err == nil {
		t.Fatal("expected header injection rejected")
	}

	// Negative validator branches.
	if err := ValidateAgentID("bad"); err == nil {
		t.Fatal("expected invalid agent id rejected")
	}
	if err := ValidatePluginID("bad"); err == nil {
		t.Fatal("expected invalid plugin id rejected")
	}
	if err := ValidateCallID("bad"); err == nil {
		t.Fatal("expected invalid call id rejected")
	}
	if err := ValidateUserCode("bad"); err == nil {
		t.Fatal("expected invalid user code rejected")
	}
	if err := ValidateChunk(CallChunkRequest{}); err == nil {
		t.Fatal("expected empty chunk rejected")
	}
	if err := ValidateChunk(CallChunkRequest{Stream: "stdout", Seq: -1}); err == nil {
		t.Fatal("expected negative chunk seq rejected")
	}
	if err := ValidateChunk(CallChunkRequest{Stream: "stdout", Data: strings.Repeat("x", MaxChunkBytes+1)}); err == nil {
		t.Fatal("expected oversized chunk rejected")
	}
	if err := ValidateResult(CallResult{Text: strings.Repeat("x", MaxResultTextBytes+1)}); err == nil {
		t.Fatal("expected oversized result text rejected")
	}
	if err := ValidateResult(CallResult{Images: []CallImage{{MIMEType: "image/svg+xml", Data: "x"}}}); err == nil {
		t.Fatal("expected unsupported image mime rejected")
	}
	if err := ValidateResult(CallResult{Images: []CallImage{{MIMEType: "image/png", Data: ""}}}); err == nil {
		t.Fatal("expected empty image payload rejected")
	}
	if err := ValidateCommandRule(CommandRule{Effect: "bogus", Program: "go"}); err == nil {
		t.Fatal("expected bad command rule effect rejected")
	}
	if err := ValidateCommandRule(CommandRule{Effect: "allow", Program: "bad/prog"}); err == nil {
		t.Fatal("expected bad command rule program rejected")
	}
	if err := ValidateCommandRule(CommandRule{Effect: "allow", Program: "go", Prefix: []string{"a\x00b"}}); err == nil {
		t.Fatal("expected NUL prefix arg rejected")
	}
	if err := ValidateCommandRule(CommandRule{Effect: "allow", Program: "go", Note: strings.Repeat("n", 201)}); err == nil {
		t.Fatal("expected oversized rule note rejected")
	}
	if err := ValidatePolicyDocument(PolicyDocument{DefaultMode: "root"}); err == nil {
		t.Fatal("expected bad policy doc mode rejected")
	}
	if err := ValidatePolicyDocument(PolicyDocument{DefaultMode: "auto", TierOverrides: map[string]bool{"Z": true}}); err == nil {
		t.Fatal("expected bad policy tier override rejected")
	}

	// Tools contract validation error checks.
	contract, err := LoadToolContract()
	if err != nil {
		t.Fatalf("LoadToolContract: %v", err)
	}
	badContract := contract
	badContract.ActiveTools = append([]ToolContractSpec(nil), contract.ActiveTools...)
	badContract.ActiveTools[0].Name = ""
	if err := ValidateToolContract(badContract); err == nil {
		t.Fatal("expected empty tool name rejected")
	}
	var pretty map[string]any
	raw, _ := json.Marshal(badContract)
	_ = json.Unmarshal(raw, &pretty)
}

func TestPluginToolsFingerprint(t *testing.T) {
	if got := PluginToolsFingerprint(nil); got != "" {
		t.Fatalf("expected empty fingerprint for nil input, got %q", got)
	}
	if got := PluginToolsFingerprint([]PluginToolSummary{{Name: "bad_name", Plugin: "notion"}}); got != "" {
		t.Fatalf("expected empty fingerprint when all entries are sanitized out, got %q", got)
	}

	toolA := PluginToolSummary{
		Name:         "ext_notion_search",
		Plugin:       "notion",
		Description:  "Search Notion pages",
		RiskTier:     "A",
		RequiredMode: "read",
		ReadOnly:     true,
		InputSchema:  map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}},
	}
	toolB := PluginToolSummary{
		Name:         "ext_linear_create_issue",
		Plugin:       "linear",
		Description:  "Create a Linear issue",
		RiskTier:     "B",
		RequiredMode: "write",
		InputSchema:  map[string]any{"type": "object", "properties": map[string]any{"title": map[string]any{"type": "string"}}},
	}

	fp1 := PluginToolsFingerprint([]PluginToolSummary{toolA, toolB})
	fp2 := PluginToolsFingerprint([]PluginToolSummary{toolB, toolA})
	if fp1 == "" || len(fp1) != 64 {
		t.Fatalf("expected 64-char sha256 hex digest, got %q", fp1)
	}
	if fp1 != fp2 {
		t.Fatalf("expected order-independent fingerprint, got %q vs %q", fp1, fp2)
	}

	toolBChanged := toolB
	toolBChanged.Description = "Create a Linear issue (updated)"
	fp3 := PluginToolsFingerprint([]PluginToolSummary{toolA, toolBChanged})
	if fp3 == fp1 {
		t.Fatal("expected description change to alter fingerprint")
	}

	toolBDestructive := toolB
	toolBDestructive.Destructive = true
	fp4 := PluginToolsFingerprint([]PluginToolSummary{toolA, toolBDestructive})
	if fp4 == fp1 {
		t.Fatal("expected destructive flag change to alter fingerprint")
	}
}
