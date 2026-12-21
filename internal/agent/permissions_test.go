package agent

import "testing"

func TestEvaluatePermissionsLastMatchWins(t *testing.T) {
	rules := []PermissionRule{
		{Action: "run_command", Resource: "*", Effect: EffectAsk},
		{Action: "run_command", Resource: "go test *", Effect: EffectAllow},
		{Action: "run_command", Resource: "git push *", Effect: EffectDeny},
		{Action: "read", Resource: "*.env", Effect: EffectDeny},
		{Action: "ext_playwright_*", Resource: "*", Effect: EffectAsk},
		{Action: "ext_playwright_snapshot", Resource: "*", Effect: EffectAllow},
	}
	if err := ValidatePermissionRules(rules); err != nil {
		t.Fatalf("ValidatePermissionRules: %v", err)
	}

	eff, _ := EvaluatePermissions(rules, "run_command", "go test ./...", EffectAsk)
	if eff != EffectAllow {
		t.Errorf("go test got %s, want allow", eff)
	}
	eff, _ = EvaluatePermissions(rules, "run_command", "git push --force", EffectAsk)
	if eff != EffectDeny {
		t.Errorf("git push got %s, want deny", eff)
	}
	eff, _ = EvaluatePermissions(rules, "read", "configs/prod.env", EffectAllow)
	if eff != EffectDeny {
		t.Errorf("prod.env got %s, want deny", eff)
	}
	eff, _ = EvaluatePermissions(rules, "ext_playwright_snapshot", "http://127.0.0.1:3000", EffectDeny)
	if eff != EffectAllow {
		t.Errorf("playwright snapshot got %s, want allow", eff)
	}
	eff, _ = EvaluatePermissions(rules, "ext_playwright_interact", "http://127.0.0.1:3000", EffectDeny)
	if eff != EffectAsk {
		t.Errorf("playwright interact got %s, want ask", eff)
	}
	eff, _ = EvaluatePermissions(rules, "unknown_tool", "x", EffectAsk)
	if eff != EffectAsk {
		t.Errorf("unmatched default got %s, want ask", eff)
	}
}

func TestExtractPermissionResource(t *testing.T) {
	if got := ExtractPermissionResource("run_command", map[string]any{"argv": []any{"go", "test", "./..."}}); got != "go test ./..." {
		t.Errorf("got %q", got)
	}
	if got := ExtractPermissionResource("read_file", map[string]any{"path": `src\..\README.md`}); got != "README.md" {
		t.Errorf("got %q", got)
	}
	if got := ExtractPermissionResource("ext_playwright_navigate", map[string]any{"url": "http://127.0.0.1:5173/"}); got != "http://127.0.0.1:5173/" {
		t.Errorf("got %q", got)
	}
}

func TestEvaluateToolPermissionsPreventsBatchAndRenameBypass(t *testing.T) {
	rules := []PermissionRule{
		{Action: "edit_file", Resource: "*.env", Effect: EffectDeny},
		{Action: "edit_file", Resource: "deploy/*", Effect: EffectAsk},
	}
	eff, _ := EvaluateToolPermissions(rules, "edit_file", map[string]any{
		"batch_edits": []any{
			map[string]any{"path": "README.md"},
			map[string]any{"path": "config/.env"},
		},
	}, EffectAllow)
	if eff != EffectDeny {
		t.Fatalf("expected batch_edits deny for .env, got %s", eff)
	}
	eff, _ = EvaluateToolPermissions(rules, "edit_file", map[string]any{
		"path":      "safe.txt",
		"rename_to": "secrets.env",
	}, EffectAllow)
	if eff != EffectDeny {
		t.Fatalf("expected rename_to deny for .env, got %s", eff)
	}
	eff, _ = EvaluateToolPermissions(rules, "edit_file", map[string]any{
		"batch_edits": []any{
			map[string]any{"path": "README.md"},
			map[string]any{"path": "deploy/prod.yaml"},
		},
	}, EffectAllow)
	if eff != EffectAsk {
		t.Fatalf("expected ask for deploy/prod.yaml, got %s", eff)
	}
}
