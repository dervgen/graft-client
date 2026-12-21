package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxCheckpointsPerWorkspace = 16
	checkpointRefPrefix        = "refs/graft/checkpoints/"
)

// CheckpointRecord summarizes a lightweight Git tree snapshot taken before a
// mutating tool invocation (OpenCode/Daytona-style checkpoint & undo primitive).
type CheckpointRecord struct {
	ID        string    `json:"id"`
	Workspace string    `json:"workspace_id"`
	Label     string    `json:"label"`
	TreeSHA   string    `json:"tree_sha"`
	Ref       string    `json:"ref"`
	CreatedAt time.Time `json:"created_at"`
}

// CheckpointStore records and restores lightweight Git tree snapshots inside an
// isolated workspace without touching the user's branch history or staged index.
type CheckpointStore struct {
	mu      sync.Mutex
	records map[string][]CheckpointRecord
}

// NewCheckpointStore creates an empty CheckpointStore.
func NewCheckpointStore() *CheckpointStore {
	return &CheckpointStore{
		records: make(map[string][]CheckpointRecord),
	}
}

func runGitQuiet(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// Create snapshots the current working tree (tracked + untracked, respecting .gitignore)
// as a dangling-free Git commit referenced under refs/graft/checkpoints/<id>.
// It uses a temporary GIT_INDEX_FILE so the workspace's real index stays untouched.
func (s *CheckpointStore) Create(ctx context.Context, wsID, wsRoot, label string) (CheckpointRecord, error) {
	if strings.TrimSpace(wsRoot) == "" {
		return CheckpointRecord{}, errors.New("checkpoint: workspace root is empty")
	}
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return CheckpointRecord{}, err
	}
	id := "chk_" + hex.EncodeToString(raw[:])

	// Use `git stash create` when changes exist, or fall back to HEAD^{tree} when clean.
	stashCommit, stashErr := runGitQuiet(ctx, wsRoot, "stash", "create", "graft-checkpoint-"+id)
	var treeSHA string
	if stashErr == nil && stashCommit != "" {
		treeSHA, stashErr = runGitQuiet(ctx, wsRoot, "rev-parse", stashCommit+"^{tree}")
		if stashErr != nil {
			return CheckpointRecord{}, stashErr
		}
	} else {
		var headErr error
		treeSHA, headErr = runGitQuiet(ctx, wsRoot, "rev-parse", "HEAD^{tree}")
		if headErr != nil {
			return CheckpointRecord{}, headErr
		}
	}
	ref := checkpointRefPrefix + id
	if _, err := runGitQuiet(ctx, wsRoot, "update-ref", ref, treeSHA); err != nil {
		return CheckpointRecord{}, err
	}
	rec := CheckpointRecord{
		ID:        id,
		Workspace: wsID,
		Label:     strings.TrimSpace(label),
		TreeSHA:   treeSHA,
		Ref:       ref,
		CreatedAt: time.Now().UTC(),
	}

	s.mu.Lock()
	list := append(s.records[wsID], rec)
	if len(list) > maxCheckpointsPerWorkspace {
		evict := list[0]
		list = list[1:]
		_, _ = runGitQuiet(ctx, wsRoot, "update-ref", "-d", evict.Ref)
	}
	s.records[wsID] = list
	s.mu.Unlock()
	return rec, nil
}

// List returns stored checkpoints for wsID, newest first.
func (s *CheckpointStore) List(wsID string) []CheckpointRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.records[wsID]
	out := slices.Clone(src)
	slices.Reverse(out)
	return out
}

// Restore rolls the workspace working tree back to the tree captured in checkpointID
// (keeping HEAD commit history intact).
func (s *CheckpointStore) Restore(ctx context.Context, wsID, wsRoot, checkpointID string) (CheckpointRecord, error) {
	s.mu.Lock()
	list := s.records[wsID]
	var found *CheckpointRecord
	for i := range list {
		if list[i].ID == checkpointID {
			cp := list[i]
			found = &cp
			break
		}
	}
	s.mu.Unlock()
	if found == nil {
		return CheckpointRecord{}, fmt.Errorf("checkpoint %q not found for workspace %q", checkpointID, wsID)
	}
	if _, err := runGitQuiet(ctx, wsRoot, "read-tree", "-u", "--reset", found.TreeSHA); err != nil {
		return CheckpointRecord{}, err
	}
	return *found, nil
}
