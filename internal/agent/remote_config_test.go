package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/envelope"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func TestApplyRemoteConfigSyncSecurityBoundaries(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := DefaultConfig()
	cfg.AgentID = "agt_0123456789ab"
	cfg.ConsoleURL = "https://graft.example.com"
	cfg.TokenFile = filepath.Join(dir, "agent.token")
	cfg.DataDir = filepath.Join(dir, "data")

	// Fail-closed when allow_remote_config=false.
	_, ackOff := ApplyRemoteConfigSync(cfgPath, cfg, protocol.ConfigSyncEvent{
		Revision: 1,
		Patch:    map[string]any{"resources": map[string]any{"max_memory_mb": float64(1024)}},
	}, false)
	if ackOff.Status != "rejected" || ackOff.ErrorCode != string(toolspec.ErrCodeRemoteConfigDisabled) {
		t.Fatalf("expected E_REMOTE_CONFIG_DISABLED, got %+v", ackOff)
	}

	cfg.Capabilities.AllowRemoteConfig = true

	// Tier 3 immutable rejected.
	_, ackImm := ApplyRemoteConfigSync(cfgPath, cfg, protocol.ConfigSyncEvent{
		Revision: 2,
		Patch:    map[string]any{"allow_unsandboxed_exec": true},
	}, false)
	if ackImm.Status != "rejected" || ackImm.ErrorCode != string(toolspec.ErrCodeConfigImmutable) {
		t.Fatalf("expected E_CONFIG_IMMUTABLE, got %+v", ackImm)
	}

	// Secret blocked.
	_, ackSec := ApplyRemoteConfigSync(cfgPath, cfg, protocol.ConfigSyncEvent{
		Revision: 3,
		Patch:    map[string]any{"plugins": map[string]any{"x": map[string]any{"env": map[string]any{"MY_PAT": "glpat-secret-value-1234"}}}},
	}, false)
	if ackSec.Status != "rejected" || ackSec.ErrorCode != string(toolspec.ErrCodeSecretPolicyBlocked) {
		t.Fatalf("expected E_SECRET_POLICY_BLOCKED, got %+v", ackSec)
	}

	// Tier 2 without proposal_id rejected.
	_, ackExp := ApplyRemoteConfigSync(cfgPath, cfg, protocol.ConfigSyncEvent{
		Revision: 4,
		Patch:    map[string]any{"resources": map[string]any{"max_memory_mb": float64(8192)}},
	}, false)
	if ackExp.Status != "rejected" || ackExp.ErrorCode != string(toolspec.ErrCodeConfigProposalReq) {
		t.Fatalf("expected E_CONFIG_PROPOSAL_REQUIRED, got %+v", ackExp)
	}

	// Tier 1 tightening applies cleanly and reports honest advisory enforcement on non-Linux/no-bwrap.
	next, ackOK := ApplyRemoteConfigSync(cfgPath, cfg, protocol.ConfigSyncEvent{
		Revision: 5,
		Patch:    map[string]any{"resources": map[string]any{"max_memory_mb": float64(1024)}},
	}, false)
	if ackOK.Status != "applied" || next.Resources.MaxMemoryMB != 1024 {
		t.Fatalf("expected Tier 1 tightening applied, got next=%+v ack=%+v", next.Resources, ackOK)
	}
	if ackOK.EnforcementMap["max_memory_mb"] != "advisory" {
		t.Fatalf("expected honest advisory enforcement without bwrap, got %+v", ackOK.EnforcementMap)
	}

	// Tier 2 with human-approved proposal_id applies cleanly.
	next2, ackProp := ApplyRemoteConfigSync(cfgPath, next, protocol.ConfigSyncEvent{
		Revision:   6,
		ProposalID: "cfgp_approved123",
		Patch:      map[string]any{"resources": map[string]any{"max_memory_mb": float64(4096)}},
	}, false)
	if ackProp.Status != "applied" || next2.Resources.MaxMemoryMB != 4096 {
		t.Fatalf("expected approved Tier 2 applied, got next=%+v ack=%+v", next2.Resources, ackProp)
	}
}

func TestSealedSecretIntakeAndGitLabBridge(t *testing.T) {
	ctx := context.Background()
	stateDir := t.TempDir()
	priv, pubB64, err := LoadOrCreateSealingKey(stateDir)
	if err != nil {
		t.Fatalf("LoadOrCreateSealingKey: %v", err)
	}
	gitStore, err := NewGitHostStore(stateDir)
	if err != nil {
		t.Fatalf("NewGitHostStore: %v", err)
	}

	mockGL := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "glpat-e2e-test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "alice"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"path_with_namespace": "team-a/service", "path": "service", "default_branch": "main", "visibility": "private"},
				{"path_with_namespace": "other/blocked", "path": "blocked", "default_branch": "main", "visibility": "private"},
			})
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/api/v4/projects/team-a%2Fservice/issues":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"iid": 7, "title": "Fix bug", "state": "opened", "author": map[string]any{"username": "bob"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGL.Close()

	box, err := envelope.SealJSONToPublicKey(pubB64, "git_account:stk_1", map[string]any{"token": "glpat-e2e-test-token"})
	if err != nil {
		t.Fatalf("SealJSONToPublicKey: %v", err)
	}
	ev := protocol.SecretSealedPushEvent{
		TicketID:   "stk_1",
		TargetKind: "git_account",
		TargetMeta: map[string]any{
			"provider":       "gitlab",
			"host":           mockGL.URL,
			"label":          "Corp GitLab",
			"repo_allowlist": []any{"team-a/*"},
			"is_default":     true,
		},
		DomainInfo: "git_account:stk_1",
		Box:        box,
	}
	if err := ApplySealedSecret(ctx, ev, priv, gitStore, nil); err != nil {
		t.Fatalf("ApplySealedSecret: %v", err)
	}
	accs := gitStore.List()
	if len(accs) != 1 || accs[0].Status != "verified" || accs[0].Username != "alice" {
		t.Fatalf("unexpected git accounts after sealed push: %+v", accs)
	}
	if strings.Contains(accs[0].MaskedHint, "e2e-test") {
		t.Fatalf("masked hint leaked token: %q", accs[0].MaskedHint)
	}

	reg, _ := workspace.NewPersistentRegistry(filepath.Join(stateDir, "ws.json"))
	gl := newLocalGitLabBridge(t.TempDir(), reg, gitStore)
	repos, err := gl.ListRepos(ctx, tools.GitHubListReposRequest{})
	if err != nil {
		t.Fatalf("GitLab ListRepos: %v", err)
	}
	if len(repos) != 1 || repos[0].FullName != "team-a/service" {
		t.Fatalf("expected repo_allowlist to filter to team-a/service, got %+v", repos)
	}
	issues, err := gl.Issues(ctx, tools.GitHubIssuesRequest{RepoURL: mockGL.URL + "/team-a/service"})
	if err != nil || issues.Count != 1 || issues.Issues[0].Title != "Fix bug" {
		t.Fatalf("GitLab Issues unexpected: res=%+v err=%v", issues, err)
	}
}
