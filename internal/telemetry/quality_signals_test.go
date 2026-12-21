package telemetry

import (
	"context"
	"strings"
	"testing"
)

func TestTurnSignalsHasMoreAndArgsPreviewTruncated(t *testing.T) {
	rec, err := NewRecorder(RecorderConfig{
		Enabled:     true,
		Dir:         t.TempDir(),
		PayloadMode: PayloadPreview,
	})
	if err != nil {
		t.Fatalf("NewRecorder failed: %v", err)
	}
	defer rec.Close(context.Background())
	turn := rec.RecordToolTurn(t.Context(), ToolTurnInput{
		SessionID: "sess_sig",
		ToolName:  "edit_file",
		Action:    "create",
		Args: map[string]any{
			"path":           "rfcs/0158.md",
			"create_content": strings.Repeat("x", maxArgStringPreview+64),
		},
		Outcome:   "ok",
		ErrorCode: "E_OK",
		HasMore:   true,
	})
	if !turn.Signals.HasMore {
		t.Fatalf("expected Signals.HasMore=true")
	}
	if !turn.Signals.ArgsPreviewTruncated {
		t.Fatalf("expected Signals.ArgsPreviewTruncated=true when create_content exceeded preview cap")
	}
	if turn.Signals.Truncated {
		t.Fatalf("expected Signals.Truncated=false (response itself was not truncated)")
	}
}
