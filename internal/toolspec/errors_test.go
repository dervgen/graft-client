package toolspec

import (
	"errors"
	"os"
	"testing"

	"github.com/dervgen/graft-client/internal/workspace"
)

func TestClassifyOutcomeAndDenialReason(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want ErrorCode
	}{
		{"nil", nil, ErrCodeOK},
		{"ws not found", workspace.ErrNotFound, ErrCodeWSNotFound},
		{"invalid id", workspace.ErrInvalidID, ErrCodeInvalidParams},
		{"sensitive", workspace.ErrSensitiveFile, ErrCodeSensitivePath},
		{"git dir", workspace.ErrGitDirProtected, ErrCodeGitInternal},
		{"path escape", workspace.ErrPathEscape, ErrCodePathJail},
		{"perm denied", workspace.ErrPermissionDenied, ErrCodeModeDenied},
		{"os not exist", os.ErrNotExist, ErrCodeNotFound},
		{"msg ws not found", errors.New("workspace not found"), ErrCodeWSNotFound},
		{"msg no such file", errors.New("open x: no such file"), ErrCodeNotFound},
		{"other", errors.New("boom"), ErrCodeInternal},
	}
	for _, tc := range cases {
		if got := ClassifyWorkspaceOrPathError(tc.err); got != tc.want {
			t.Errorf("Classify(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}

	if got := OutcomeForErrorCode(ErrCodeOK); got != "ok" {
		t.Errorf("Outcome(OK) = %q", got)
	}
	if got := OutcomeForErrorCode(ErrCodePathJail); got != "denied" {
		t.Errorf("Outcome(PathJail) = %q", got)
	}
	if got := OutcomeForErrorCode(ErrCodeInternal); got != "tool_is_error" {
		t.Errorf("Outcome(Internal) = %q", got)
	}

	denials := map[ErrorCode]string{
		ErrCodePathJail:          "path_escape",
		ErrCodeGitInternal:       "git_internal",
		ErrCodeSensitivePath:     "sensitive_path",
		ErrCodeCmdAllowlist:      "cmd_allowlist",
		ErrCodeModeDenied:        "mode_denied",
		ErrCodeBaselineImmutable: "baseline_immutable",
		ErrCodeSessionMismatch:   "session_mismatch",
		ErrCodeProtectedBranch:   "protected_branch",
		ErrCodeNotFound:          "",
	}
	for code, want := range denials {
		if got := SecurityDenialReason(code); got != want {
			t.Errorf("SecurityDenialReason(%q) = %q, want %q", code, got, want)
		}
	}
}

func TestCatalogBuilders(t *testing.T) {
	if got := len(Catalog(false)); got != 11 {
		t.Fatalf("Catalog(false) len = %d, want 11", got)
	}
	if got := len(Catalog(true)); got != 19 {
		t.Fatalf("Catalog(true) len = %d, want 19", got)
	}
	if got := len(CatalogWithOptions(true, true)); got != 20 {
		t.Fatalf("CatalogWithOptions(true,true) len = %d, want 20", got)
	}
	if got := len(CatalogWithAllOptions(true, true, true, true)); got != 26 {
		t.Fatalf("CatalogWithAllOptions len = %d, want 26", got)
	}
	if got := len(GitHubCatalog()); got != 8 {
		t.Fatalf("GitHubCatalog len = %d, want 8", got)
	}
	if got := len(FleetCatalog()); got != 3 {
		t.Fatalf("FleetCatalog len = %d, want 3", got)
	}
	if _, ok := FindSpec(DefaultCatalog(), "no_such_tool"); ok {
		t.Fatal("expected missing tool lookup to return false")
	}
}
