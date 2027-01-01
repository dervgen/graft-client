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
	"github.com/dervgen/graft-common/workspace"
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
	ArgsSchema         map[string]tools.RepoPlaybookArgSchema
	ParamTierOverrides map[string]map[string]string
	SecretEnv          map[string]string
	RepoKey            string
	WorkspaceRoot      string
	ActionID           string
	Category           string
	ScriptRelPath      string
	Interpreter        string
	RiskTier           string
	Network            string
	PinnedBy           string
	AllowedEnvKeys     []string
	DefaultDryRun      bool
	Destructive        bool
}

// ActionTrustStore manages `<DataDir>/trusted-actions.json` with atomic 0600 persistence,
// live mtime/size-based disk reload, and concurrency-safe lookup, pinning, and revocation
// bound to (workspace_root / repo_key, action_id).
type ActionTrustStore struct {
	onChange      func()
	loadedInfo    os.FileInfo
	loadedModTime time.Time
	path          string
	pins          []tools.ActionTrustPin
	loadedSize    int64
	mu            sync.Mutex
	loadedExists  bool
}

// SetOnChange registers an optional non-blocking callback invoked (outside s.mu)
// whenever ActionTrustStore detects that trusted-actions.json changed, was added,
// or was removed on disk.
func (s *ActionTrustStore) SetOnChange(fn func()) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.onChange = fn
	s.mu.Unlock()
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
	info, statErr := os.Lstat(s.path)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			s.pins = nil
			s.loadedExists = false
			s.loadedSize = 0
			s.loadedModTime = time.Time{}
			s.loadedInfo = nil
			return nil
		}
		s.pins = nil
		return fmt.Errorf("agent: stat %s: %w", trustedActionsFileName, statErr)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		s.pins = nil
		s.loadedExists = false
		s.loadedSize = 0
		s.loadedModTime = time.Time{}
		s.loadedInfo = nil
		return fmt.Errorf("agent: %s must be a regular non-symlink file", trustedActionsFileName)
	}
	raw, err := atomicfile.ReadFileNoFollow(s.path, maxTrustedActionsBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.pins = nil
			s.loadedExists = false
			s.loadedSize = 0
			s.loadedModTime = time.Time{}
			s.loadedInfo = nil
			return nil
		}
		s.pins = nil
		s.loadedExists = true
		s.loadedSize = info.Size()
		s.loadedModTime = info.ModTime()
		_ = os.SameFile(info, info)
		s.loadedInfo = info
		return fmt.Errorf("agent: read %s: %w", trustedActionsFileName, err)
	}
	var doc TrustedActionsFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		// Fail closed: clear in-memory pins if trusted-actions.json is corrupted on disk.
		s.pins = nil
		s.loadedExists = true
		s.loadedSize = info.Size()
		s.loadedModTime = info.ModTime()
		_ = os.SameFile(info, info)
		s.loadedInfo = info
		return fmt.Errorf("agent: parse %s: %w", trustedActionsFileName, err)
	}
	if doc.SchemaVersion != 0 && doc.SchemaVersion != 1 {
		s.pins = nil
		s.loadedExists = true
		s.loadedSize = info.Size()
		s.loadedModTime = info.ModTime()
		_ = os.SameFile(info, info)
		s.loadedInfo = info
		return fmt.Errorf("agent: unsupported %s schema_version %d", trustedActionsFileName, doc.SchemaVersion)
	}
	s.pins = doc.Pins
	s.loadedExists = true
	s.loadedSize = info.Size()
	s.loadedModTime = info.ModTime()
	// Prime file identity eagerly so Windows os.SameFile captures the current file index before a future atomic rename.
	_ = os.SameFile(info, info)
	s.loadedInfo = info
	return nil
}

// refreshIfChangedLocked checks os.Lstat(s.path) under s.mu and reloads via atomicfile.ReadFileNoFollow
// whenever trusted-actions.json changes, is atomically replaced (os.SameFile), or is removed on disk
// (P0-2: live CLI trust/revoke without restart). It returns true if the on-disk trust state changed,
// was added, was removed, or cleared pins on corruption.
func (s *ActionTrustStore) refreshIfChangedLocked() bool {
	if s.path == "" {
		return false
	}
	info, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if s.loadedExists || len(s.pins) > 0 {
				s.pins = nil
				s.loadedExists = false
				s.loadedSize = 0
				s.loadedModTime = time.Time{}
				s.loadedInfo = nil
				return true
			}
			return false
		}
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		// Fail closed if trusted-actions.json was replaced with a symlink.
		changed := s.loadedExists || len(s.pins) > 0
		s.pins = nil
		s.loadedExists = false
		s.loadedSize = 0
		s.loadedModTime = time.Time{}
		s.loadedInfo = nil
		return changed
	}
	if s.loadedExists && s.loadedInfo != nil && os.SameFile(s.loadedInfo, info) && info.Size() == s.loadedSize && info.ModTime().Equal(s.loadedModTime) {
		return false
	}
	prevExists := s.loadedExists
	hadPins := len(s.pins) > 0
	if err := s.reloadLocked(); err != nil {
		return hadPins
	}
	return s.loadedExists || prevExists
}

func (s *ActionTrustStore) persistPinsLocked(pins []tools.ActionTrustPin) error {
	if s.path == "" {
		return nil
	}
	doc := TrustedActionsFile{
		SchemaVersion: 1,
		Pins:          append([]tools.ActionTrustPin(nil), pins...),
	}
	if doc.Pins == nil {
		doc.Pins = []tools.ActionTrustPin{}
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := atomicfile.WriteFile0600(s.path, raw); err != nil {
		return err
	}
	if info, statErr := os.Lstat(s.path); statErr == nil && info.Mode().IsRegular() {
		s.loadedExists = true
		s.loadedSize = info.Size()
		s.loadedModTime = info.ModTime()
		_ = os.SameFile(info, info)
		s.loadedInfo = info
	}
	return nil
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

func clonePin(p tools.ActionTrustPin) tools.ActionTrustPin {
	cp := p
	cp.SecretEnv = cloneStringMap(p.SecretEnv)
	cp.AllowedEnvKeys = append([]string(nil), p.AllowedEnvKeys...)
	cp.ArgsSchema = tools.CloneRepoPlaybookArgsSchema(p.ArgsSchema)
	cp.ParamTierOverrides = cloneNestedStringMap(p.ParamTierOverrides)
	return cp
}

func cloneNestedStringMap(in map[string]map[string]string) map[string]map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]map[string]string, len(in))
	for k, vm := range in {
		if len(vm) == 0 {
			continue
		}
		out[k] = cloneStringMap(vm)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// TrustAction computes the live SHA-256 of the repository script via os.OpenRoot + O_NOFOLLOW
// and atomically persists a host Trust Pin (including pinned args_schema & param_tier_overrides)
// in `<DataDir>/trusted-actions.json` (0600).
func (s *ActionTrustStore) TrustAction(in TrustActionInput) (tools.ActionTrustPin, error) {
	if s == nil {
		return tools.ActionTrustPin{}, errors.New("agent: action trust store is nil")
	}
	actionID := strings.ToLower(strings.TrimSpace(in.ActionID))
	if !validExtIDRe.MatchString(actionID) {
		return tools.ActionTrustPin{}, fmt.Errorf("agent: invalid action_id %q", in.ActionID)
	}
	category := strings.ToLower(strings.TrimSpace(in.Category))
	if category != "" && !validExtCatSet[category] {
		return tools.ActionTrustPin{}, fmt.Errorf("agent: invalid category %q", in.Category)
	}
	wsRoot := canonicalWorkspaceRoot(in.WorkspaceRoot)
	if wsRoot == "" {
		return tools.ActionTrustPin{}, errors.New("agent: workspace_root is required for trust pinning")
	}
	interp := strings.ToLower(strings.TrimSpace(in.Interpreter))
	if interp == "" && tools.IsDisallowedWindowsShimCommand(in.ScriptRelPath) {
		return tools.ActionTrustPin{}, fmt.Errorf("agent: windows script shim %q cannot be trusted without an explicit interpreter", in.ScriptRelPath)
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

	// Validate no tier downgrade in declared param overrides.
	baseRank := tools.ActionRiskTierRank(tier)
	schemaOverrides := tools.ExtractParamTierOverrides(in.ArgsSchema)
	for _, src := range []map[string]map[string]string{schemaOverrides, in.ParamTierOverrides} {
		for pk, vm := range src {
			for pv, ovTier := range vm {
				norm := strings.ToUpper(strings.TrimSpace(ovTier))
				if norm != "A" && norm != "B" && norm != "C" {
					return tools.ActionTrustPin{}, fmt.Errorf("agent: param %q tier_overrides[%q] invalid tier %q", pk, pv, ovTier)
				}
				if tools.ActionRiskTierRank(norm) < baseRank {
					return tools.ActionTrustPin{}, fmt.Errorf("agent: param %q tier_overrides[%q] cannot downgrade base risk_tier %s to %s", pk, pv, tier, norm)
				}
			}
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
	clonedSchema := tools.CloneRepoPlaybookArgsSchema(in.ArgsSchema)
	mergedOverrides := tools.MergeParamTierOverridesMonotonic(tier, schemaOverrides, in.ParamTierOverrides)
	pin := tools.ActionTrustPin{
		ArgsSchema:         clonedSchema,
		ParamTierOverrides: mergedOverrides,
		SecretEnv:          cloneStringMap(in.SecretEnv),
		RepoKey:            normalizeRepoKey(in.RepoKey),
		WorkspaceRoot:      wsRoot,
		ActionID:           actionID,
		Category:           category,
		ScriptRelPath:      strings.TrimSpace(in.ScriptRelPath),
		Interpreter:        interp,
		SHA256:             shaHex,
		ArgsSchemaSHA256:   tools.CanonicalArgsSchemaSHA256(clonedSchema),
		RiskTier:           tier,
		DefaultDryRun:      in.DefaultDryRun,
		Destructive:        in.Destructive,
		Network:            netMode,
		AllowedEnvKeys:     append([]string(nil), in.AllowedEnvKeys...),
		PinnedAt:           time.Now().UTC().Format(time.RFC3339),
		PinnedBy:           pinnedBy,
	}

	s.mu.Lock()
	changed := s.refreshIfChangedLocked()
	cb := s.onChange
	nextPins := make([]tools.ActionTrustPin, len(s.pins))
	copy(nextPins, s.pins)
	replaced := false
	for i := range nextPins {
		if pinMatchesScope(nextPins[i], wsRoot, pin.RepoKey, actionID) {
			nextPins[i] = pin
			replaced = true
			break
		}
	}
	if !replaced {
		nextPins = append(nextPins, pin)
	}
	// P1-7: Commit s.pins in memory ONLY after atomic disk persistence succeeds.
	if err := s.persistPinsLocked(nextPins); err != nil {
		s.mu.Unlock()
		if changed && cb != nil {
			cb()
		}
		return tools.ActionTrustPin{}, err
	}
	s.pins = nextPins
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
	return clonePin(pin), nil
}

// RevokeAction removes any matching trust pin bound to (workspace_root / repo_key, action_id).
func (s *ActionTrustStore) RevokeAction(wsRoot, repoKey, actionID string) (bool, error) {
	if s == nil {
		return false, errors.New("agent: action trust store is nil")
	}
	s.mu.Lock()
	changed := s.refreshIfChangedLocked()
	cb := s.onChange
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
		s.mu.Unlock()
		if changed && cb != nil {
			cb()
		}
		return false, nil
	}
	// P1-7: Commit s.pins in memory ONLY after atomic disk persistence succeeds.
	if err := s.persistPinsLocked(kept); err != nil {
		s.mu.Unlock()
		if changed && cb != nil {
			cb()
		}
		return false, err
	}
	s.pins = kept
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
	return true, nil
}

// GetPin returns the matching host Trust Pin for (wsRoot, repoKey, actionID),
// transparently reloading from disk if trusted-actions.json changed or was removed.
func (s *ActionTrustStore) GetPin(wsRoot, repoKey, actionID string) (tools.ActionTrustPin, bool) {
	if s == nil {
		return tools.ActionTrustPin{}, false
	}
	s.mu.Lock()
	changed := s.refreshIfChangedLocked()
	cb := s.onChange
	var found tools.ActionTrustPin
	ok := false
	for _, p := range s.pins {
		if pinMatchesScope(p, wsRoot, repoKey, actionID) {
			found = clonePin(p)
			ok = true
			break
		}
	}
	s.mu.Unlock()
	if changed && cb != nil {
		cb()
	}
	return found, ok
}

// ListPins returns a sorted copy of all stored host Trust Pins,
// transparently reloading from disk if trusted-actions.json changed or was removed.
func (s *ActionTrustStore) ListPins() []tools.ActionTrustPin {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	changed := s.refreshIfChangedLocked()
	cb := s.onChange
	out := s.cloneSortedPinsLocked()
	s.mu.Unlock()
	if changed && cb != nil {
		cb()
	}
	return out
}

// listPinsQuiet returns a sorted copy of all stored host Trust Pins, refreshing from disk
// if changed, without invoking s.onChange (prevents sendHeartbeat self-trigger loops).
func (s *ActionTrustStore) listPinsQuiet() []tools.ActionTrustPin {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	_ = s.refreshIfChangedLocked()
	out := s.cloneSortedPinsLocked()
	s.mu.Unlock()
	return out
}

func (s *ActionTrustStore) cloneSortedPinsLocked() []tools.ActionTrustPin {
	out := make([]tools.ActionTrustPin, len(s.pins))
	for i, p := range s.pins {
		out[i] = clonePin(p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].WorkspaceRoot != out[j].WorkspaceRoot {
			return out[i].WorkspaceRoot < out[j].WorkspaceRoot
		}
		return out[i].ActionID < out[j].ActionID
	})
	return out
}

// ActionBridge adapts local extensions, ActionTrustStore, ActivityStore, workspace registry,
// and cloud readiness into tools.ActionProvider and heartbeat ActionDescriptors.
type ActionBridge struct {
	TrustStore       *ActionTrustStore
	Activity         *ActivityStore
	Registry         *workspace.Registry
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

func mergeActionDescriptorMonotonic(a, b protocol.ActionDescriptor) protocol.ActionDescriptor {
	mergedBase := tools.MaxActionRiskTier(a.BaseTier, b.BaseTier)
	destructive := a.Destructive || b.Destructive
	if destructive {
		mergedBase = "C"
	}
	bEscalates := tools.ActionRiskTierRank(b.BaseTier) > tools.ActionRiskTierRank(a.BaseTier) || (b.Destructive && !a.Destructive)
	cat := a.Category
	if cat == "" || (bEscalates && b.Category != "") {
		cat = b.Category
	}
	src := a.Source
	if src == "" || (bEscalates && b.Source != "") {
		src = b.Source
	}
	return protocol.ActionDescriptor{
		ActionID:           a.ActionID,
		Category:           cat,
		BaseTier:           mergedBase,
		Source:             src,
		Destructive:        destructive,
		DefaultDryRun:      a.DefaultDryRun || b.DefaultDryRun,
		ParamTierOverrides: tools.MergeParamTierOverridesMonotonic(mergedBase, a.ParamTierOverrides, b.ParamTierOverrides),
	}
}

// SanitizedDescriptors builds bounded, non-sensitive protocol.ActionDescriptor entries for heartbeats.
// It advertises:
//  1. Host extensions (`host:<id>`),
//  2. Trust-pinned `repo_script` playbooks (`repo:<id>`),
//  3. Registered workspace `.agents/graft.json` v2 `orchestrated` playbooks (Tier A non-destructive)
//     and resolved `host_extension` playbook aliases (inheriting the host extension's tier/overrides).
//
// Untrusted `repo_script` playbooks are intentionally never advertised (fail closed).
// When multiple workspaces define or pin the same `repo:<id>`, descriptors are merged monotonically
// (max BaseTier, OR Destructive, OR DefaultDryRun, monotonic union of ParamTierOverrides).
func (b *ActionBridge) SanitizedDescriptors() []protocol.ActionDescriptor {
	if b == nil {
		return nil
	}
	var out []protocol.ActionDescriptor
	idxByID := make(map[string]int)
	appendOrMerge := func(desc protocol.ActionDescriptor) {
		clean, ok := protocol.SanitizeActionDescriptor(desc)
		if !ok {
			return
		}
		if idx, exists := idxByID[clean.ActionID]; exists {
			out[idx] = mergeActionDescriptorMonotonic(out[idx], clean)
			return
		}
		idxByID[clean.ActionID] = len(out)
		out = append(out, clean)
	}

	hostByID := make(map[string]HostExtension)
	if strings.TrimSpace(b.DataDir) != "" {
		exts, _ := LoadHostExtensions(b.DataDir)
		for _, ext := range exts {
			hostByID[ext.ID] = ext
			appendOrMerge(ext.ToActionDescriptor("host:" + ext.ID))
		}
	}
	if b.TrustStore != nil {
		for _, pin := range b.TrustStore.listPinsQuiet() {
			baseTier := protocol.NormalizeActionRiskTier(pin.RiskTier)
			overrides := tools.MergeParamTierOverridesMonotonic(
				baseTier,
				pin.ParamTierOverrides,
				tools.ExtractParamTierOverrides(pin.ArgsSchema),
			)
			appendOrMerge(protocol.ActionDescriptor{
				ActionID:           "repo:" + pin.ActionID,
				Category:           pin.Category,
				BaseTier:           baseTier,
				Source:             "repo_script",
				Destructive:        pin.Destructive,
				DefaultDryRun:      pin.DefaultDryRun,
				ParamTierOverrides: overrides,
			})
		}
	}
	if b.Registry != nil {
		wsList := b.Registry.List()
		sort.Slice(wsList, func(i, j int) bool { return wsList[i].ID < wsList[j].ID })
		for _, ws := range wsList {
			pbs, ok := tools.LoadRepoPlaybooks(ws.Root)
			if !ok {
				continue
			}
			for _, pb := range pbs {
				switch pb.Execution.Kind {
				case "orchestrated":
					// protocol.SanitizeActionDescriptor accepts host_extension, repo_playbook, repo_script.
					// Advertise orchestrated playbooks as Tier A non-destructive repo_playbook descriptors.
					appendOrMerge(protocol.ActionDescriptor{
						ActionID:      "repo:" + pb.ID,
						Category:      pb.Category,
						BaseTier:      "A",
						Source:        "repo_playbook",
						Destructive:   false,
						DefaultDryRun: false,
					})
				case "host_extension":
					if refExt, exists := hostByID[pb.Execution.ExtensionID]; exists {
						if pb.ID == refExt.ID {
							// Identical ID is already advertised as "host:<id>"; skip redundant
							// "repo:<id>" descriptor so bare action_id routes unambiguously to host:<id>.
							continue
						}
						appendOrMerge(refExt.ToActionDescriptor("repo:" + pb.ID))
					}
				}
			}
		}
	}
	return protocol.SanitizeActionDescriptors(out)
}
