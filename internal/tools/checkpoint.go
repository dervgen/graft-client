package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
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
	CommitSHA string    `json:"commit_sha"`
	Ref       string    `json:"ref"`
	CreatedAt time.Time `json:"created_at"`
}

// CheckpointStore records and restores lightweight Git snapshots (tracked + untracked
// files respecting .gitignore) inside an isolated workspace without modifying HEAD or
// the user's real .git/index.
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

func runGitSafe(ctx context.Context, dir string, extraEnv []string, args ...string) (string, error) {
	fullArgs := append([]string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = dir
	env := append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
	)
	cmd.Env = append(env, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// Create snapshots tracked and untracked files (respecting .gitignore) using a
// temporary GIT_INDEX_FILE so the real index stays untouched, then wraps the tree
// in a commit object stored under refs/graft/checkpoints/<id>.
func (s *CheckpointStore) Create(ctx context.Context, wsID, wsRoot, label string) (CheckpointRecord, error) {
	if strings.TrimSpace(wsRoot) == "" {
		return CheckpointRecord{}, errors.New("checkpoint: workspace root is empty")
	}
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return CheckpointRecord{}, err
	}
	id := "chk_" + hex.EncodeToString(raw[:])

	tmpIdx, err := os.CreateTemp("", "graft-chk-index-*")
	if err != nil {
		return CheckpointRecord{}, err
	}
	tmpIdxPath := tmpIdx.Name()
	_ = tmpIdx.Close()
	_ = os.Remove(tmpIdxPath) // git expects non-existent path or valid index file
	defer func() { _ = os.Remove(tmpIdxPath) }()

	idxEnv := []string{"GIT_INDEX_FILE=" + tmpIdxPath}
	// Seed temporary index from HEAD if present (silently allow unborn repositories).
	if headSHA, hErr := runGitSafe(ctx, wsRoot, nil, "rev-parse", "--verify", "HEAD"); hErr == nil && headSHA != "" {
		if _, err := runGitSafe(ctx, wsRoot, idxEnv, "read-tree", headSHA); err != nil {
			return CheckpointRecord{}, err
		}
	}
	if _, err := runGitSafe(ctx, wsRoot, idxEnv, "add", "-A"); err != nil {
		return CheckpointRecord{}, err
	}
	treeSHA, err := runGitSafe(ctx, wsRoot, idxEnv, "write-tree")
	if err != nil {
		return CheckpointRecord{}, err
	}
	commitEnv := []string{
		"GIT_AUTHOR_NAME=graft-checkpoint",
		"GIT_AUTHOR_EMAIL=checkpoint@graft.local",
		"GIT_COMMITTER_NAME=graft-checkpoint",
		"GIT_COMMITTER_EMAIL=checkpoint@graft.local",
	}
	commitSHA, err := runGitSafe(ctx, wsRoot, commitEnv, "commit-tree", treeSHA, "-m", "graft-checkpoint "+id)
	if err != nil {
		return CheckpointRecord{}, err
	}
	ref := checkpointRefPrefix + id
	if _, err := runGitSafe(ctx, wsRoot, nil, "update-ref", ref, commitSHA); err != nil {
		return CheckpointRecord{}, err
	}
	rec := CheckpointRecord{
		ID:        id,
		Workspace: wsID,
		Label:     strings.TrimSpace(label),
		TreeSHA:   treeSHA,
		CommitSHA: commitSHA,
		Ref:       ref,
		CreatedAt: time.Now().UTC(),
	}

	s.mu.Lock()
	list := append(s.records[wsID], rec)
	if len(list) > maxCheckpointsPerWorkspace {
		evict := list[0]
		list = list[1:]
		_, _ = runGitSafe(ctx, wsRoot, nil, "update-ref", "-d", evict.Ref)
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
// (keeping HEAD commit history intact and restoring untracked files that were captured).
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
	if _, err := runGitSafe(ctx, wsRoot, nil, "read-tree", "-u", "--reset", found.TreeSHA); err != nil {
		return CheckpointRecord{}, err
	}
	return *found, nil
}
