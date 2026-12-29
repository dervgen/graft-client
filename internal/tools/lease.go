package tools

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	maxLeaseStateBytes   = 4 << 20
	leaseSchemaVersion   = 1
	maxOwnerSessionIDLen = 128
	maxOwnerClientIDLen  = 64
	maskedLeaseHandle    = "[MASKED_HANDLE]"

	// PooledForkReuseDebounce is the maximum age for idempotently reusing a fork
	// on a pooled transport connection lacking ClientSessionID when purpose matches (RFC-0040).
	PooledForkReuseDebounce = 60 * time.Second
)

var reLeaseHandle = regexp.MustCompile(`\bwlh_[0-9a-fA-F]{16,}\b`)

// MaskLeaseHandles scrubs opaque strict lease handles (wlh_*) from strings destined
// for logs, chunk previews, or audit tables while leaving direct tool responses intact.
func MaskLeaseHandles(s string) string {
	if s == "" || !strings.Contains(s, "wlh_") {
		return s
	}
	return reLeaseHandle.ReplaceAllString(s, maskedLeaseHandle)
}

// MaskLeaseHandleArgs returns a shallow copy of args with lease_handle masked when present.
func MaskLeaseHandleArgs(args map[string]any) map[string]any {
	if len(args) == 0 {
		return args
	}
	if _, ok := args["lease_handle"]; !ok {
		return args
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		if k == "lease_handle" {
			out[k] = maskedLeaseHandle
			continue
		}
		out[k] = v
	}
	return out
}

func normalizeOwnerToken(raw string, maxLen int) string {
	s := strings.TrimSpace(raw)
	if len(s) <= maxLen {
		return s
	}
	// Hash over-long identifiers instead of truncating to prevent cross-session prefix collisions
	// and avoid slicing multi-byte UTF-8 sequences mid-rune.
	sum := sha256.Sum256([]byte(s))
	return "h_" + hex.EncodeToString(sum[:16])
}

// ErrSessionMismatch indicates a session attempted to mutate, fork incompatibly,
// or operate on a workspace/task owned by a different active session.
var ErrSessionMismatch = errors.New("tools: session mismatch")

// SessionOwner identifies the MCP transport session and/or conversation-level
// client session associated with an incoming tool call.
type SessionOwner struct {
	SessionID       string `json:"session_id,omitempty"`
	ClientSessionID string `json:"client_session_id,omitempty"`
}

// Normalize trims whitespace and deterministically bounds over-long identifiers without prefix collisions.
func (o SessionOwner) Normalize() SessionOwner {
	return SessionOwner{
		SessionID:       normalizeOwnerToken(o.SessionID, maxOwnerSessionIDLen),
		ClientSessionID: normalizeOwnerToken(o.ClientSessionID, maxOwnerClientIDLen),
	}
}

// IsEmpty reports whether both transport and client session identifiers are empty.
func (o SessionOwner) IsEmpty() bool {
	return o.SessionID == "" && o.ClientSessionID == ""
}

// ConflictsWith reports whether caller explicitly identifies a different session than o.
// Stateless calls with empty identifiers return false to preserve reconnect/restart resume.
func (o SessionOwner) ConflictsWith(caller SessionOwner) bool {
	owner := o.Normalize()
	c := caller.Normalize()
	if owner.IsEmpty() || c.IsEmpty() {
		return false
	}
	if owner.ClientSessionID != "" && c.ClientSessionID != "" {
		return owner.ClientSessionID != c.ClientSessionID
	}
	if owner.SessionID != "" && c.SessionID != "" {
		return owner.SessionID != c.SessionID
	}
	return false
}

// MatchesOwner reports whether lease owner matches caller cleanly for idempotent fork reuse.
// It is symmetrical with ConflictsWith: if both sides carry ClientSessionID, compare ClientSessionID;
// otherwise fall back to comparing SessionID when both sides carry it.
func (o SessionOwner) MatchesOwner(caller SessionOwner) bool {
	owner := o.Normalize()
	c := caller.Normalize()
	if owner.IsEmpty() || c.IsEmpty() {
		return false
	}
	if owner.ClientSessionID != "" && c.ClientSessionID != "" {
		return owner.ClientSessionID == c.ClientSessionID
	}
	if owner.SessionID != "" && c.SessionID != "" {
		return owner.SessionID == c.SessionID
	}
	return false
}

// DisplayID returns a concise human-readable owner label for error messages.
func (o SessionOwner) DisplayID() string {
	n := o.Normalize()
	if n.ClientSessionID != "" {
		return n.ClientSessionID
	}
	return n.SessionID
}

type sessionOwnerCtxKey struct{}

// WithSessionOwner attaches caller SessionOwner metadata to ctx.
func WithSessionOwner(ctx context.Context, owner SessionOwner) context.Context {
	clean := owner.Normalize()
	if clean.IsEmpty() {
		return ctx
	}
	return context.WithValue(ctx, sessionOwnerCtxKey{}, clean)
}

// SessionOwnerFromContext extracts the normalized SessionOwner from ctx, if present.
func SessionOwnerFromContext(ctx context.Context) SessionOwner {
	if ctx == nil {
		return SessionOwner{}
	}
	v, ok := ctx.Value(sessionOwnerCtxKey{}).(SessionOwner)
	if !ok {
		return SessionOwner{}
	}
	return v.Normalize()
}

// WorkspaceLease persists which session created and owns a session-scoped worktree.
type WorkspaceLease struct {
	BoundAt           time.Time    `json:"bound_at"`
	Owner             SessionOwner `json:"owner"`
	WorkspaceID       string       `json:"workspace_id"`
	LeaseHandleHash   string       `json:"lease_handle_hash,omitempty"`
	SourceWorkspaceID string       `json:"source_workspace_id,omitempty"`
	Repo              string       `json:"repo,omitempty"`
	Ref               string       `json:"ref,omitempty"`
	Purpose           string       `json:"purpose,omitempty"`
	Mode              string       `json:"mode,omitempty"`
}

func generateLeaseHandle() (plain, hashHex string, err error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	plain = "wlh_" + hex.EncodeToString(buf)
	sum := sha256.Sum256([]byte(plain))
	return plain, hex.EncodeToString(sum[:]), nil
}

func hashLeaseHandle(plain string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(plain)))
	return hex.EncodeToString(sum[:])
}

func matchLeaseHandleHash(expectedHash, provided string) bool {
	if expectedHash == "" {
		return true
	}
	clean := strings.TrimSpace(provided)
	if clean == "" {
		return false
	}
	got := hashLeaseHandle(clean)
	return subtle.ConstantTimeCompare([]byte(expectedHash), []byte(got)) == 1
}

type ownerLockEntry struct {
	mu   sync.Mutex
	refs int
}

type persistedLeaseState struct {
	Leases  map[string]WorkspaceLease `json:"leases"`
	Version int                       `json:"version"`
}

// LeaseStore maintains a concurrency-safe, optionally persisted map of session worktree leases.
type LeaseStore struct {
	leases     map[string]WorkspaceLease
	ownerLocks map[string]*ownerLockEntry
	path       string
	mu         sync.RWMutex
	ownerMu    sync.Mutex
}

// NewLeaseStore loads existing workspace leases from path (or creates an in-memory store when empty).
func NewLeaseStore(path string) (*LeaseStore, error) {
	s := &LeaseStore{
		path:       strings.TrimSpace(path),
		leases:     make(map[string]WorkspaceLease),
		ownerLocks: make(map[string]*ownerLockEntry),
	}
	if s.path == "" {
		return s, nil
	}
	raw, err := atomicfile.ReadFileNoFollow(s.path, maxLeaseStateBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("tools: read workspace lease state %q: %w", s.path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return s, nil
	}
	var doc persistedLeaseState
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("tools: decode workspace lease state %q: %w", s.path, err)
	}
	for id, lease := range doc.Leases {
		cleanID := strings.TrimSpace(id)
		if cleanID == "" {
			continue
		}
		lease.WorkspaceID = cleanID
		lease.Owner = lease.Owner.Normalize()
		if lease.Owner.IsEmpty() && lease.LeaseHandleHash == "" {
			continue
		}
		s.leases[cleanID] = lease
	}
	return s, nil
}

func (s *LeaseStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	doc := persistedLeaseState{
		Version: leaseSchemaVersion,
		Leases:  s.leases,
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteFile0600(s.path, raw)
}

// LockOwner serializes concurrent fork_workspace calls belonging to the same session owner
// so millisecond-parallel retries (even mixing SessionID-only and ClientSessionID calls)
// cannot create duplicate orphan worktrees.
func (s *LeaseStore) LockOwner(caller SessionOwner) func() {
	if s == nil {
		return func() {}
	}
	clean := caller.Normalize()
	if clean.IsEmpty() {
		return func() {}
	}
	keys := make([]string, 0, 2)
	if clean.ClientSessionID != "" {
		keys = append(keys, "client:"+clean.ClientSessionID)
	}
	if clean.SessionID != "" {
		keys = append(keys, "mcp:"+clean.SessionID)
	}
	sort.Strings(keys)

	s.ownerMu.Lock()
	if s.ownerLocks == nil {
		s.ownerLocks = make(map[string]*ownerLockEntry)
	}
	entries := make([]*ownerLockEntry, len(keys))
	for i, key := range keys {
		entry, ok := s.ownerLocks[key]
		if !ok {
			entry = &ownerLockEntry{}
			s.ownerLocks[key] = entry
		}
		entry.refs++
		entries[i] = entry
	}
	s.ownerMu.Unlock()

	for _, entry := range entries {
		entry.mu.Lock()
	}
	return func() {
		for i := len(entries) - 1; i >= 0; i-- {
			entries[i].mu.Unlock()
		}
		s.ownerMu.Lock()
		for i, key := range keys {
			entries[i].refs--
			if entries[i].refs <= 0 {
				delete(s.ownerLocks, key)
			}
		}
		s.ownerMu.Unlock()
	}
}

// Bind records ownership (and optional strict lease token hash) for a newly created session workspace.
// Leases with neither owner nor token hash are ignored so stateless non-strict forks stay unrestricted.
func (s *LeaseStore) Bind(lease WorkspaceLease) error {
	if s == nil {
		return nil
	}
	lease.WorkspaceID = strings.TrimSpace(lease.WorkspaceID)
	lease.Owner = lease.Owner.Normalize()
	if lease.WorkspaceID == "" || (lease.Owner.IsEmpty() && lease.LeaseHandleHash == "") {
		return nil
	}
	if lease.BoundAt.IsZero() {
		lease.BoundAt = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, hadPrev := s.leases[lease.WorkspaceID]
	s.leases[lease.WorkspaceID] = lease
	if err := s.saveLocked(); err != nil {
		if hadPrev {
			s.leases[lease.WorkspaceID] = prev
		} else {
			delete(s.leases, lease.WorkspaceID)
		}
		return err
	}
	return nil
}

// Get returns the lease for wsID if present.
func (s *LeaseStore) Get(wsID string) (WorkspaceLease, bool) {
	if s == nil {
		return WorkspaceLease{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	lease, ok := s.leases[strings.TrimSpace(wsID)]
	return lease, ok
}

// OwnedWorkspaceIDs returns the set of leased workspace IDs owned by caller
// together with the most recently bound workspace ID (fail-closed when caller is empty).
func (s *LeaseStore) OwnedWorkspaceIDs(caller SessionOwner) (owned map[string]bool, latestID string) {
	if s == nil {
		return nil, ""
	}
	clean := caller.Normalize()
	if clean.IsEmpty() {
		return nil, ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var bestTime time.Time
	for id, lease := range s.leases {
		if !lease.Owner.MatchesOwner(clean) {
			continue
		}
		if owned == nil {
			owned = make(map[string]bool, 4)
		}
		owned[id] = true
		if latestID == "" || lease.BoundAt.After(bestTime) || (lease.BoundAt.Equal(bestTime) && id > latestID) {
			latestID = id
			bestTime = lease.BoundAt
		}
	}
	return owned, latestID
}

// Delete removes the lease for wsID when a workspace is evicted or deleted.
func (s *LeaseStore) Delete(wsID string) error {
	if s == nil {
		return nil
	}
	cleanID := strings.TrimSpace(wsID)
	if cleanID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.leases[cleanID]
	if !ok {
		return nil
	}
	delete(s.leases, cleanID)
	if err := s.saveLocked(); err != nil {
		s.leases[cleanID] = prev
		return err
	}
	return nil
}

// PruneMissing removes persisted lease records whose workspaces no longer exist in reg
// (for example after expiration or manual deletion while graft-agent was offline).
func (s *LeaseStore) PruneMissing(reg *workspace.Registry) (int, error) {
	if s == nil || reg == nil {
		return 0, nil
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := make(map[string]WorkspaceLease)
	for id, lease := range s.leases {
		ws, err := reg.Get(id)
		if err != nil || ws.IsExpired(now) {
			removed[id] = lease
			delete(s.leases, id)
		}
	}
	if len(removed) == 0 {
		return 0, nil
	}
	if err := s.saveLocked(); err != nil {
		for id, lease := range removed {
			s.leases[id] = lease
		}
		return 0, err
	}
	return len(removed), nil
}

// CheckAccess verifies caller does not conflict with the recorded owner of wsID.
func (s *LeaseStore) CheckAccess(wsID string, caller SessionOwner) (WorkspaceLease, error) {
	return s.CheckAccessWithHandle(wsID, caller, "")
}

// CheckAccessWithHandle enforces strict lease_handle possession when a lease carries LeaseHandleHash
// (protecting even fully stateless calls with empty SessionOwner), and otherwise checks session owner.
func (s *LeaseStore) CheckAccessWithHandle(wsID string, caller SessionOwner, providedHandle string) (WorkspaceLease, error) {
	if s == nil {
		return WorkspaceLease{}, nil
	}
	lease, ok := s.Get(wsID)
	if !ok {
		return WorkspaceLease{}, nil
	}
	if lease.LeaseHandleHash != "" {
		if !matchLeaseHandleHash(lease.LeaseHandleHash, providedHandle) {
			return lease, fmt.Errorf("%w: workspace %q requires a valid lease_handle (strict_lease enabled)", ErrSessionMismatch, wsID)
		}
		return lease, nil
	}
	if lease.Owner.ConflictsWith(caller) {
		return lease, fmt.Errorf("%w: workspace %q is owned by another session (%s)", ErrSessionMismatch, wsID, lease.Owner.DisplayID())
	}
	return lease, nil
}

// FindReusableFork looks up the most recently bound active session workspace owned by caller.
// It returns ErrSessionMismatch when the caller already owns a live workspace for incompatible
// source/repo/ref/mode arguments (unless force_new=true is passed by the caller).
func (s *LeaseStore) FindReusableFork(
	caller SessionOwner,
	srcID, repo, ref string,
	requestedMode workspace.PermissionMode,
	reg *workspace.Registry,
) (workspace.Workspace, bool, error) {
	return s.FindReusableForkWithPurpose(caller, srcID, repo, ref, "", requestedMode, reg, false)
}

// FindReusableForkWithPurpose extends FindReusableFork with RFC-0040 pooled-client
// purpose + debounce isolation. When pooled is true and caller has no explicit
// ClientSessionID, reuse occurs only within PooledForkReuseDebounce when
// (source/repo, ref, mode, purpose) all match; otherwise a fresh isolated fork is
// allowed without emitting ErrSessionMismatch.
func (s *LeaseStore) FindReusableForkWithPurpose(
	caller SessionOwner,
	srcID, repo, ref, purpose string,
	requestedMode workspace.PermissionMode,
	reg *workspace.Registry,
	pooled bool,
) (workspace.Workspace, bool, error) {
	if s == nil || reg == nil {
		return workspace.Workspace{}, false, nil
	}
	clean := caller.Normalize()
	if clean.IsEmpty() {
		return workspace.Workspace{}, false, nil
	}
	now := time.Now().UTC()

	s.mu.RLock()
	var best WorkspaceLease
	var hasBest bool
	for _, lease := range s.leases {
		if !lease.Owner.MatchesOwner(clean) {
			continue
		}
		if !hasBest || lease.BoundAt.After(best.BoundAt) || (lease.BoundAt.Equal(best.BoundAt) && lease.WorkspaceID > best.WorkspaceID) {
			ws, err := reg.Get(lease.WorkspaceID)
			if err != nil || ws.Kind != workspace.KindSession || ws.Immutable || ws.IsExpired(now) {
				continue
			}
			best = lease
			hasBest = true
		}
	}
	s.mu.RUnlock()

	if !hasBest {
		return workspace.Workspace{}, false, nil
	}
	ws, err := reg.Get(best.WorkspaceID)
	if err != nil || ws.Kind != workspace.KindSession || ws.Immutable || ws.IsExpired(now) {
		return workspace.Workspace{}, false, nil //nolint:nilerr // stale lease workspace simply falls back to creating a fresh fork
	}

	if pooled && clean.ClientSessionID == "" {
		if best.BoundAt.IsZero() || now.Sub(best.BoundAt) > PooledForkReuseDebounce {
			return workspace.Workspace{}, false, nil
		}
		if srcID != "" && best.SourceWorkspaceID != "" && best.SourceWorkspaceID != srcID {
			return workspace.Workspace{}, false, nil
		}
		if repo != "" && ws.Repo != "" && !strings.EqualFold(ws.Repo, repo) {
			return workspace.Workspace{}, false, nil
		}
		if ref != "" && best.Ref != "" && best.Ref != ref {
			return workspace.Workspace{}, false, nil
		}
		if requestedMode != "" && ws.Mode != requestedMode {
			return workspace.Workspace{}, false, nil
		}
		wantPurpose := workspace.SanitizePurpose(purpose)
		bestPurpose := workspace.SanitizePurpose(best.Purpose)
		if wantPurpose == "" || bestPurpose == "" || !strings.EqualFold(bestPurpose, wantPurpose) {
			return workspace.Workspace{}, false, nil
		}
		return ws, true, nil
	}

	if srcID != "" && best.SourceWorkspaceID != "" && best.SourceWorkspaceID != srcID {
		return workspace.Workspace{}, false, fmt.Errorf("%w: session is already bound to workspace %q (source %q); pass force_new=true to fork from %q", ErrSessionMismatch, ws.ID, best.SourceWorkspaceID, srcID)
	}
	if repo != "" && ws.Repo != "" && !strings.EqualFold(ws.Repo, repo) {
		return workspace.Workspace{}, false, fmt.Errorf("%w: session is already bound to workspace %q (repo %q); pass force_new=true to fork repo %q", ErrSessionMismatch, ws.ID, ws.Repo, repo)
	}
	if ref != "" && best.Ref != "" && best.Ref != ref {
		return workspace.Workspace{}, false, fmt.Errorf("%w: session is already bound to workspace %q (ref %q); pass force_new=true to fork ref %q", ErrSessionMismatch, ws.ID, best.Ref, ref)
	}
	if requestedMode != "" && ws.Mode != requestedMode {
		return workspace.Workspace{}, false, fmt.Errorf("%w: session is already bound to workspace %q (mode %q); pass force_new=true to fork mode %q", ErrSessionMismatch, ws.ID, ws.Mode, requestedMode)
	}
	return ws, true, nil
}
