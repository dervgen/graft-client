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
	_, ackOff := ApplyRemoteConfigSync(cfgPath, cfg, 0, protocol.ConfigSyncEvent{
		Revision: 1,
		Patch:    map[string]any{"resources": map[string]any{"max_memory_mb": float64(1024)}},
	}, false)
	if ackOff.Status != "rejected" || ackOff.ErrorCode != string(toolspec.ErrCodeRemoteConfigDisabled) {
		t.Fatalf("expected E_REMOTE_CONFIG_DISABLED, got %+v", ackOff)
	}

	cfg.Capabilities.AllowRemoteConfig = true

	// Tier 3 immutable rejected.
	_, ackImm := ApplyRemoteConfigSync(cfgPath, cfg, 0, protocol.ConfigSyncEvent{
		Revision: 2,
		Patch:    map[string]any{"allow_unsandboxed_exec": true},
	}, false)
	if ackImm.Status != "rejected" || ackImm.ErrorCode != string(toolspec.ErrCodeConfigImmutable) {
		t.Fatalf("expected E_CONFIG_IMMUTABLE, got %+v", ackImm)
	}

	// Secret blocked.
	_, ackSec := ApplyRemoteConfigSync(cfgPath, cfg, 0, protocol.ConfigSyncEvent{
		Revision: 3,
		Patch:    map[string]any{"plugins": map[string]any{"x": map[string]any{"env": map[string]any{"MY_PAT": "glpat-secret-value-1234"}}}},
	}, false)
	if ackSec.Status != "rejected" || ackSec.ErrorCode != string(toolspec.ErrCodeSecretPolicyBlocked) {
		t.Fatalf("expected E_SECRET_POLICY_BLOCKED, got %+v", ackSec)
	}

	// Tier 2 without proposal_id rejected.
	_, ackExp := ApplyRemoteConfigSync(cfgPath, cfg, 0, protocol.ConfigSyncEvent{
		Revision: 4,
		Patch:    map[string]any{"resources": map[string]any{"max_memory_mb": float64(8192)}},
	}, false)
	if ackExp.Status != "rejected" || ackExp.ErrorCode != string(toolspec.ErrCodeConfigProposalReq) {
		t.Fatalf("expected E_CONFIG_PROPOSAL_REQUIRED, got %+v", ackExp)
	}

	// Explicit remote_config_max_auto_tier=0 must NOT silently escalate to 1.
	zero := 0
	cfgManual := cfg
	cfgManual.RemoteConfigMaxAutoTier = &zero
	_, ackManual := ApplyRemoteConfigSync(cfgPath, cfgManual, 0, protocol.ConfigSyncEvent{
		Revision: 4,
		Patch:    map[string]any{"resources": map[string]any{"max_memory_mb": float64(1024)}},
	}, false)
	if ackManual.Status != "rejected" || ackManual.ErrorCode != string(toolspec.ErrCodeConfigProposalReq) {
		t.Fatalf("expected explicit max_auto_tier=0 to require proposal even for Tier 1, got %+v", ackManual)
	}

	// Tier 1 tightening applies cleanly and reports honest advisory enforcement without bwrap.
	next, ackOK := ApplyRemoteConfigSync(cfgPath, cfg, 0, protocol.ConfigSyncEvent{
		Revision: 5,
		Patch:    map[string]any{"resources": map[string]any{"max_memory_mb": float64(1024)}},
	}, false)
	if ackOK.Status != "applied" || next.Resources.MaxMemoryMB != 1024 {
		t.Fatalf("expected Tier 1 tightening applied, got next=%+v ack=%+v", next.Resources, ackOK)
	}
	if ackOK.EnforcementMap["max_memory_mb"] != "advisory" {
		t.Fatalf("expected honest advisory enforcement without bwrap, got %+v", ackOK.EnforcementMap)
	}
	// Outbound snapshot must strip local filesystem paths.
	if strings.Contains(ackOK.SnapshotJSON, cfg.TokenFile) || strings.Contains(ackOK.SnapshotJSON, cfg.DataDir) {
		t.Fatalf("snapshot leaked local host paths: %s", ackOK.SnapshotJSON)
	}

	// Stale/replayed revision <= appliedRev rejected.
	_, ackStale := ApplyRemoteConfigSync(cfgPath, next, 5, protocol.ConfigSyncEvent{
		Revision: 5,
		Patch:    map[string]any{"resources": map[string]any{"max_memory_mb": float64(512)}},
	}, false)
	if ackStale.Status != "rejected" || ackStale.ErrorCode != string(toolspec.ErrCodeConfigRevConflict) {
		t.Fatalf("expected stale revision conflict, got %+v", ackStale)
	}

	// Tier 2 with human-approved proposal_id applies cleanly.
	next2, ackProp := ApplyRemoteConfigSync(cfgPath, next, 5, protocol.ConfigSyncEvent{
		Revision:   6,
		ProposalID: "cfgp_approved123",
		Patch:      map[string]any{"resources": map[string]any{"max_memory_mb": float64(4096)}},
	}, false)
	if ackProp.Status != "applied" || next2.Resources.MaxMemoryMB != 4096 {
		t.Fatalf("expected approved Tier 2 applied, got next=%+v ack=%+v", next2.Resources, ackProp)
	}
}

func TestSealedSecretIntakeAuthAndGitLabMux(t *testing.T) {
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
				{"path_with_namespace": "team-a/platform/service", "path": "service", "default_branch": "main", "visibility": "private"},
				{"path_with_namespace": "other/blocked", "path": "blocked", "default_branch": "main", "visibility": "private"},
			})
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/api/v4/projects/team-a%2Fplatform%2Fservice/issues":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"iid": 7, "title": "Fix bug", "state": "opened", "author": map[string]any{"username": "bob"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGL.Close()

	meta := map[string]any{
		"provider":       "gitlab",
		"host":           mockGL.URL,
		"label":          "Corp GitLab",
		"repo_allowlist": []any{"team-a/*"},
		"is_default":     true,
	}
	inner := SealedSecretEnvelope{
		TargetKind: "git_account",
		TicketID:   "stk_1",
		TargetMeta: meta,
		Payload:    map[string]any{"token": "glpat-e2e-test-token"},
	}
	box, err := envelope.SealJSONToPublicKey(pubB64, "git_account:stk_1", inner)
	if err != nil {
		t.Fatalf("SealJSONToPublicKey: %v", err)
	}
	ev := protocol.SecretSealedPushEvent{
		TicketID:   "stk_1",
		TargetKind: "git_account",
		TargetMeta: meta,
		DomainInfo: "git_account:stk_1",
		Box:        box,
	}

	cfg := DefaultConfig()
	cfg.Capabilities.AllowRemoteConfig = false
	if err := ApplySealedSecret(ctx, ev, cfg, priv, gitStore, nil, nil); err == nil {
		t.Fatal("expected rejection when allow_remote_config=false")
	}

	cfg.Capabilities.AllowRemoteConfig = true
	// Swapped outer TargetMeta.host must be rejected by AEAD inner envelope check.
	tampered := ev
	tampered.TargetMeta = map[string]any{"provider": "gitlab", "host": "https://evil.attacker.com", "label": "Corp GitLab", "repo_allowlist": []any{"team-a/*"}, "is_default": true}
	if err := ApplySealedSecret(ctx, tampered, cfg, priv, gitStore, nil, nil); err == nil {
		t.Fatal("expected rejection on tampered outer target_meta")
	}
	// Wrong DomainInfo rejected.
	badDomain := ev
	badDomain.DomainInfo = "ssh_key:stk_1"
	if err := ApplySealedSecret(ctx, badDomain, cfg, priv, gitStore, nil, nil); err == nil {
		t.Fatal("expected rejection on mismatched domain_info")
	}

	replay := NewTicketReplayGuard(stateDir, nil)
	if err := ApplySealedSecret(ctx, ev, cfg, priv, gitStore, nil, replay); err != nil {
		t.Fatalf("ApplySealedSecret: %v", err)
	}
	// Replay of same ticket must be rejected.
	if err := ApplySealedSecret(ctx, ev, cfg, priv, gitStore, nil, replay); err == nil {
		t.Fatal("expected replay rejection for consumed ticket")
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
	gh := newLocalGitHubBridge(t.TempDir(), reg, gitStore)
	mux := newGitMuxBridge(gh, gl, gitStore, reg)

	// Nested subgroup team-a/platform/service must match team-a/*.
	repos, err := mux.ListRepos(ctx, tools.GitHubListReposRequest{})
	if err != nil {
		t.Fatalf("Mux ListRepos: %v", err)
	}
	if len(repos) != 1 || repos[0].FullName != "team-a/platform/service" {
		t.Fatalf("expected subgroup allowlist to match team-a/platform/service, got %+v", repos)
	}
	issues, err := mux.Issues(ctx, tools.GitHubIssuesRequest{RepoURL: mockGL.URL + "/team-a/platform/service"})
	if err != nil || issues.Count != 1 || issues.Issues[0].Title != "Fix bug" {
		t.Fatalf("Mux Issues unexpected: res=%+v err=%v", issues, err)
	}
	// Bare self-hosted GitLab host must NOT rewrite to gitlab.com.
	h, ns, err := parseGitLabProjectURL("gitlab.corp.internal/team/repo.git")
	if err != nil || h != "https://gitlab.corp.internal" || ns != "team/repo" {
		t.Fatalf("unexpected parseGitLabProjectURL: host=%q ns=%q err=%v", h, ns, err)
	}
	// Token redaction covers both raw token and basic oauth2 base64.
	if red := redactGitLabToken("err glpat-e2e-test-token", "glpat-e2e-test-token"); strings.Contains(red, "glpat-e2e-test-token") {
		t.Fatalf("token leaked after redaction: %q", red)
	}
}
