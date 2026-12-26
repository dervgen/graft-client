package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	trustedActionsFileName = "trusted-actions.json"
	maxTrustedActionsBytes = 512 * 1024
)

// TrustedActionsFile is the on-disk JSON schema for `<DataDir>/trusted-actions.json` (0600).
type TrustedActionsFile struct {
	Pins          []tools.ActionTrustPin `json:"pins"`
	SchemaVersion int                    `json:"schema_version"`
}

// TrustActionInput configures host-local SHA-256 trust pinning for a repository script playbook.
type TrustActionInput struct {
	SecretEnv      map[string]string
	RepoKey        string
	WorkspaceRoot  string
	ActionID       string
	ScriptRelPath  string
	Interpreter    string
	RiskTier       string
	Network        string
	PinnedBy       string
	AllowedEnvKeys []string
	DefaultDryRun  bool
	Destructive    bool
}

// ActionTrustStore manages `<DataDir>/trusted-actions.json` with atomic 0600 persistence
// and concurrency-safe lookup, pinning, and revocation bound to (workspace_root / repo_key, action_id).
type ActionTrustStore struct {
	path string
	pins []tools.ActionTrustPin
	mu   sync.RWMutex
}

// NewActionTrustStore loads or initializes `<dataDir>/trusted-actions.json`.
func NewActionTrustStore(dataDir string) (*ActionTrustStore, error) {
	p := filepath.Join(strings.TrimSpace(dataDir), trustedActionsFileName)
	st := &ActionTrustStore{path: p}
	if strings.TrimSpace(dataDir) == "" {
		return st, nil
	}
	if err := st.reloadLocked(); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *ActionTrustStore) reloadLocked() error {
	if s.path == "" {
		return nil
	}
	raw, err := atomicfile.ReadFileNoFollow(s.path, maxTrustedActionsBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.pins = nil
			return nil
		}
		return fmt.Errorf("agent: read %s: %w", trustedActionsFileName, err)
	}
	var doc TrustedActionsFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("agent: parse %s: %w", trustedActionsFileName, err)
	}
	if doc.SchemaVersion != 0 && doc.SchemaVersion != 1 {
		return fmt.Errorf("agent: unsupported %s schema_version %d", trustedActionsFileName, doc.SchemaVersion)
	}
	s.pins = doc.Pins
	return nil
}

func (s *ActionTrustStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	doc := TrustedActionsFile{
		SchemaVersion: 1,
		Pins:          append([]tools.ActionTrustPin(nil), s.pins...),
	}
	if doc.Pins == nil {
		doc.Pins = []tools.ActionTrustPin{}
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicfile.WriteFile0600(s.path, raw)
}

func canonicalWorkspaceRoot(wsRoot string) string {
	trimmed := strings.TrimSpace(wsRoot)
	if trimmed == "" {
		return ""
	}
	if abs, err := filepath.Abs(trimmed); err == nil {
		trimmed = abs
	}
	if resolved, err := filepath.EvalSymlinks(trimmed); err == nil && resolved != "" {
		trimmed = resolved
	}
	return filepath.Clean(trimmed)
}

func normalizeRepoKey(repoKey string) string {
	s := strings.TrimSpace(repoKey)
	s = strings.TrimSuffix(s, ".git")
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	return strings.ToLower(strings.Trim(s, "/"))
}

func pinMatchesScope(pin tools.ActionTrustPin, wsRoot, repoKey, actionID string) bool {
	if !strings.EqualFold(strings.TrimSpace(pin.ActionID), strings.TrimSpace(actionID)) {
		return false
	}
	wantRoot := canonicalWorkspaceRoot(wsRoot)
	pinRoot := canonicalWorkspaceRoot(pin.WorkspaceRoot)
	if pinRoot == "" || wantRoot == "" || pinRoot != wantRoot {
		return false
	}
	wantRepo := normalizeRepoKey(repoKey)
	pinRepo := normalizeRepoKey(pin.RepoKey)
	if pinRepo != "" && wantRepo != "" && pinRepo != wantRepo {
		return false
	}
	return true
}

// TrustAction computes the live SHA-256 of the repository script via os.OpenRoot + O_NOFOLLOW
// and atomically persists a host Trust Pin in `<DataDir>/trusted-actions.json` (0600).
func (s *ActionTrustStore) TrustAction(in TrustActionInput) (tools.ActionTrustPin, error) {
	actionID := strings.ToLower(strings.TrimSpace(in.ActionID))
	if !validExtIDRe.MatchString(actionID) {
		return tools.ActionTrustPin{}, fmt.Errorf("agent: invalid action_id %q", in.ActionID)
	}
	wsRoot := canonicalWorkspaceRoot(in.WorkspaceRoot)
	if wsRoot == "" {
		return tools.ActionTrustPin{}, errors.New("agent: workspace_root is required for trust pinning")
	}
	tier := strings.ToUpper(strings.TrimSpace(in.RiskTier))
	if tier == "" {
		tier = "B"
	}
	if tier != "A" && tier != "B" && tier != "C" {
		return tools.ActionTrustPin{}, fmt.Errorf("agent: invalid risk_tier %q (expected A, B, or C)", in.RiskTier)
	}
	if in.Destructive && tier != "C" {
		return tools.ActionTrustPin{}, errors.New("agent: destructive action pin requires risk_tier C")
	}
	netMode := strings.ToLower(strings.TrimSpace(in.Network))
	if netMode == "" {
		netMode = "offline"
	}
	if netMode != "offline" && netMode != "host" {
		return tools.ActionTrustPin{}, fmt.Errorf("agent: invalid network mode %q (expected offline or host)", in.Network)
	}
	for ck, hk := range in.SecretEnv {
		if !validEnvKeyRe.MatchString(strings.TrimSpace(ck)) || configspec.IsProtectedEnvKey(ck) {
			return tools.ActionTrustPin{}, fmt.Errorf("agent: secret_env key %q is invalid or protected", ck)
		}
		if !validEnvKeyRe.MatchString(strings.TrimSpace(hk)) || isProtectedPluginHostSecretEnvKey(hk) {
			return tools.ActionTrustPin{}, fmt.Errorf("agent: secret_env host var %q is invalid or protected", hk)
		}
	}
	for _, k := range in.AllowedEnvKeys {
		if !validEnvKeyRe.MatchString(strings.TrimSpace(k)) || configspec.IsProtectedEnvKey(k) {
			return tools.ActionTrustPin{}, fmt.Errorf("agent: allowed_env_keys entry %q is invalid or protected", k)
		}
	}

	shaHex, _, err := tools.ComputeWorkspaceScriptSHA256(wsRoot, in.ScriptRelPath)
	if err != nil {
		return tools.ActionTrustPin{}, fmt.Errorf("agent: hash repo script %q: %w", in.ScriptRelPath, err)
	}
	pinnedBy := strings.TrimSpace(in.PinnedBy)
	if pinnedBy == "" {
		pinnedBy = "cli:local"
	}
	pin := tools.ActionTrustPin{
		RepoKey:        normalizeRepoKey(in.RepoKey),
		WorkspaceRoot:  wsRoot,
		ActionID:       actionID,
		ScriptRelPath:  strings.TrimSpace(in.ScriptRelPath),
		Interpreter:    strings.ToLower(strings.TrimSpace(in.Interpreter)),
		SHA256:         shaHex,
		RiskTier:       tier,
		DefaultDryRun:  in.DefaultDryRun,
		Destructive:    in.Destructive,
		Network:        netMode,
		SecretEnv:      cloneStringMap(in.SecretEnv),
		AllowedEnvKeys: append([]string(nil), in.AllowedEnvKeys...),
		PinnedAt:       time.Now().UTC().Format(time.RFC3339),
		PinnedBy:       pinnedBy,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	replaced := false
	for i := range s.pins {
		if pinMatchesScope(s.pins[i], wsRoot, pin.RepoKey, actionID) {
			s.pins[i] = pin
			replaced = true
			break
		}
	}
	if !replaced {
		s.pins = append(s.pins, pin)
	}
	if err := s.persistLocked(); err != nil {
		return tools.ActionTrustPin{}, err
	}
	return pin, nil
}

// RevokeAction removes any matching trust pin bound to (workspace_root / repo_key, action_id).
func (s *ActionTrustStore) RevokeAction(wsRoot, repoKey, actionID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := make([]tools.ActionTrustPin, 0, len(s.pins))
	removed := false
	for _, p := range s.pins {
		if pinMatchesScope(p, wsRoot, repoKey, actionID) {
			removed = true
			continue
		}
		kept = append(kept, p)
	}
	if !removed {
		return false, nil
	}
	s.pins = kept
	if err := s.persistLocked(); err != nil {
		return false, err
	}
	return true, nil
}

// GetPin returns the matching host Trust Pin for (wsRoot, repoKey, actionID).
func (s *ActionTrustStore) GetPin(wsRoot, repoKey, actionID string) (tools.ActionTrustPin, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.pins {
		if pinMatchesScope(p, wsRoot, repoKey, actionID) {
			cp := p
			cp.SecretEnv = cloneStringMap(p.SecretEnv)
			cp.AllowedEnvKeys = append([]string(nil), p.AllowedEnvKeys...)
			return cp, true
		}
	}
	return tools.ActionTrustPin{}, false
}

// ListPins returns a sorted copy of all stored host Trust Pins.
func (s *ActionTrustStore) ListPins() []tools.ActionTrustPin {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]tools.ActionTrustPin, len(s.pins))
	for i, p := range s.pins {
		cp := p
		cp.SecretEnv = cloneStringMap(p.SecretEnv)
		cp.AllowedEnvKeys = append([]string(nil), p.AllowedEnvKeys...)
		out[i] = cp
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].WorkspaceRoot != out[j].WorkspaceRoot {
			return out[i].WorkspaceRoot < out[j].WorkspaceRoot
		}
		return out[i].ActionID < out[j].ActionID
	})
	return out
}

// ActionBridge adapts local extensions, ActionTrustStore, ActivityStore, and cloud readiness
// into tools.ActionProvider and heartbeat ActionDescriptors.
type ActionBridge struct {
	TrustStore       *ActionTrustStore
	Activity         *ActivityStore
	CloudReadinessFn func(ctx context.Context) map[string]any
	DataDir          string
}

var _ tools.ActionProvider = (*ActionBridge)(nil)

// ListHostExtensions loads and returns all valid host extensions from `<DataDir>/extensions/`.
func (b *ActionBridge) ListHostExtensions() []tools.ActionExtensionSpec {
	if b == nil || strings.TrimSpace(b.DataDir) == "" {
		return nil
	}
	exts, _ := LoadHostExtensions(b.DataDir)
	out := make([]tools.ActionExtensionSpec, 0, len(exts))
	for _, ext := range exts {
		out = append(out, ext.ToActionExtensionSpec())
	}
	return out
}

// LookupTrustPin delegates to the underlying ActionTrustStore.
func (b *ActionBridge) LookupTrustPin(wsRoot, repoKey, actionID string) (tools.ActionTrustPin, bool) {
	if b == nil || b.TrustStore == nil {
		return tools.ActionTrustPin{}, false
	}
	return b.TrustStore.GetPin(wsRoot, repoKey, actionID)
}

// CloudReadiness returns optional sanitized cloud plugin readiness metadata for list_actions.
func (b *ActionBridge) CloudReadiness(ctx context.Context) map[string]any {
	if b == nil || b.CloudReadinessFn == nil {
		return nil
	}
	return b.CloudReadinessFn(ctx)
}

// RecordActionAudit persists redacted action execution telemetry into local SQLite agent.db.
func (b *ActionBridge) RecordActionAudit(ev tools.ActionAuditEvent) {
	if b == nil || b.Activity == nil {
		return
	}
	_ = b.Activity.RecordOperation(OperationRecord{
		Event:         "action_exec",
		Tool:          "run_action",
		Action:        ev.ActionID,
		RiskTier:      ev.EffectiveTier,
		WorkspaceID:   ev.WorkspaceID,
		Status:        ev.Status,
		DurationMS:    ev.DurationMS,
		ExitCode:      ev.ExitCode,
		IsError:       ev.Status != "ok",
		ArgvPreview:   ev.ArgvPreview,
		ResultPreview: ev.OutputPreview,
	})
}

// SanitizedDescriptors builds bounded, non-sensitive protocol.ActionDescriptor entries for heartbeats.
func (b *ActionBridge) SanitizedDescriptors() []protocol.ActionDescriptor {
	if b == nil {
		return nil
	}
	var out []protocol.ActionDescriptor
	if strings.TrimSpace(b.DataDir) != "" {
		exts, _ := LoadHostExtensions(b.DataDir)
		for _, ext := range exts {
			out = append(out, ext.ToActionDescriptor("host:"+ext.ID))
		}
	}
	if b.TrustStore != nil {
		for _, pin := range b.TrustStore.ListPins() {
			out = append(out, protocol.ActionDescriptor{
				ActionID:      "repo:" + pin.ActionID,
				BaseTier:      protocol.NormalizeActionRiskTier(pin.RiskTier),
				Source:        "repo_script",
				Destructive:   pin.Destructive,
				DefaultDryRun: pin.DefaultDryRun,
			})
		}
	}
	return protocol.SanitizeActionDescriptors(out)
}
