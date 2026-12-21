package workspace

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/atomicfile"
)

const (
	maxWorkspaceNotesBytes     = 32 * 1024
	maxWorkspaceChecklistItems = 64
	maxWorkspaceFindings       = 64
)

// ErrNotesInvalid indicates invalid workspace_notes input parameters or quota overflow.
var ErrNotesInvalid = errors.New("workspace: invalid notes")

// ChecklistItem represents one persistent task step tracked in workspace_notes.
type ChecklistItem struct {
	Title  string `json:"title"`
	Status string `json:"status"`
}

// WorkspaceNotes stores structured plan, checklist, and findings for one workspace
// outside the git working tree so repository diffs remain clean.
type WorkspaceNotes struct {
	WorkspaceID string          `json:"workspace_id"`
	Goal        string          `json:"goal,omitempty"`
	Plan        string          `json:"plan,omitempty"`
	Checklist   []ChecklistItem `json:"checklist,omitempty"`
	Findings    []string        `json:"findings,omitempty"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// NotesUpdate specifies partial or full updates applied to a workspace's persisted notes.
type NotesUpdate struct {
	Goal          *string
	Plan          *string
	Checklist     *[]ChecklistItem
	Findings      *[]string
	AppendFinding string
}

// NotesStore persists per-workspace scratchpads under <DataDir>/state/notes/<ws_id>.json
// (or in memory when dir is empty).
type NotesStore struct {
	mu    sync.Mutex
	dir   string
	mem   map[string]WorkspaceNotes
	nowFn func() time.Time
}

// NewNotesStore initializes a NotesStore backed by dir (or memory-only if dir == "").
func NewNotesStore(dir string) (*NotesStore, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed != "" {
		if err := os.MkdirAll(trimmed, 0o700); err != nil {
			return nil, fmt.Errorf("workspace: mkdir notes dir: %w", err)
		}
	}
	return &NotesStore{
		dir:   trimmed,
		mem:   make(map[string]WorkspaceNotes),
		nowFn: func() time.Time { return time.Now().UTC() },
	}, nil
}

func (s *NotesStore) notePath(wsID string) (string, error) {
	if err := ValidateID(wsID); err != nil {
		return "", err
	}
	if s.dir == "" {
		return "", nil
	}
	return filepath.Join(s.dir, wsID+".json"), nil
}

// Get loads persisted notes for wsID if present.
func (s *NotesStore) Get(wsID string) (WorkspaceNotes, bool, error) {
	if s == nil {
		return WorkspaceNotes{}, false, nil
	}
	p, err := s.notePath(wsID)
	if err != nil {
		return WorkspaceNotes{}, false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if p == "" {
		n, ok := s.mem[wsID]
		return cloneWorkspaceNotes(n), ok, nil
	}
	raw, err := readNotesFileBounded(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return WorkspaceNotes{}, false, nil
		}
		return WorkspaceNotes{}, false, fmt.Errorf("workspace: read notes %q: %w", wsID, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return WorkspaceNotes{}, false, nil
	}
	var notes WorkspaceNotes
	if err := json.Unmarshal(raw, &notes); err != nil {
		backup := fmt.Sprintf("%s.corrupt-%d", p, time.Now().UTC().UnixNano())
		if renErr := os.Rename(p, backup); renErr != nil {
			return WorkspaceNotes{}, false, fmt.Errorf("workspace: decode notes %q (backup failed: %w): %w", wsID, renErr, err)
		}
		return WorkspaceNotes{}, false, nil
	}
	notes.WorkspaceID = wsID
	return notes, true, nil
}

// Set merges upd into the workspace's notes and persists atomically.
func (s *NotesStore) Set(wsID string, upd NotesUpdate) (WorkspaceNotes, error) {
	if s == nil {
		return WorkspaceNotes{}, errors.New("workspace: notes store is nil")
	}
	p, err := s.notePath(wsID)
	if err != nil {
		return WorkspaceNotes{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var cur WorkspaceNotes
	var corruptRaw bool
	var corruptErr error
	if p == "" {
		cur = cloneWorkspaceNotes(s.mem[wsID])
	} else if raw, rErr := readNotesFileBounded(p); rErr == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if uErr := json.Unmarshal(raw, &cur); uErr != nil {
			corruptRaw = true
			corruptErr = uErr
			cur = WorkspaceNotes{}
		}
	} else if rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
		return WorkspaceNotes{}, fmt.Errorf("workspace: read notes %q: %w", wsID, rErr)
	}

	cur.WorkspaceID = wsID
	if upd.Goal != nil {
		cur.Goal = strings.TrimSpace(*upd.Goal)
	}
	if upd.Plan != nil {
		cur.Plan = strings.TrimSpace(*upd.Plan)
	}
	if upd.Checklist != nil {
		if len(*upd.Checklist) > maxWorkspaceChecklistItems {
			return WorkspaceNotes{}, fmt.Errorf("%w: checklist exceeds maximum %d items", ErrNotesInvalid, maxWorkspaceChecklistItems)
		}
		cleanList := make([]ChecklistItem, 0, len(*upd.Checklist))
		for idx, item := range *upd.Checklist {
			title := strings.TrimSpace(item.Title)
			if title == "" {
				return WorkspaceNotes{}, fmt.Errorf("%w: checklist[%d].title must not be empty", ErrNotesInvalid, idx)
			}
			status := strings.ToLower(strings.TrimSpace(item.Status))
			if status == "" {
				status = "pending"
			}
			switch status {
			case "pending", "in_progress", "done", "blocked":
			default:
				return WorkspaceNotes{}, fmt.Errorf("%w: checklist[%d].status %q invalid (expected pending, in_progress, done, or blocked)", ErrNotesInvalid, idx, item.Status)
			}
			cleanList = append(cleanList, ChecklistItem{Title: title, Status: status})
		}
		cur.Checklist = cleanList
	}
	if upd.Findings != nil {
		if len(*upd.Findings) > maxWorkspaceFindings {
			return WorkspaceNotes{}, fmt.Errorf("%w: findings exceed maximum %d entries", ErrNotesInvalid, maxWorkspaceFindings)
		}
		cleanFindings := make([]string, 0, len(*upd.Findings))
		for _, f := range *upd.Findings {
			if tf := strings.TrimSpace(f); tf != "" {
				cleanFindings = append(cleanFindings, tf)
			}
		}
		cur.Findings = cleanFindings
	}
	if tf := strings.TrimSpace(upd.AppendFinding); tf != "" {
		if len(cur.Findings) >= maxWorkspaceFindings {
			return WorkspaceNotes{}, fmt.Errorf("%w: findings exceed maximum %d entries", ErrNotesInvalid, maxWorkspaceFindings)
		}
		cur.Findings = append(cur.Findings, tf)
	}
	cur.UpdatedAt = s.nowFn().UTC()

	encoded, err := json.MarshalIndent(cur, "", "  ")
	if err != nil {
		return WorkspaceNotes{}, fmt.Errorf("workspace: marshal notes: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxWorkspaceNotesBytes {
		return WorkspaceNotes{}, fmt.Errorf("%w: notes exceed %d byte limit (%d bytes)", ErrNotesInvalid, maxWorkspaceNotesBytes, len(encoded))
	}

	if p == "" {
		s.mem[wsID] = cloneWorkspaceNotes(cur)
		return cur, nil
	}
	if corruptRaw {
		backup := fmt.Sprintf("%s.corrupt-%d", p, time.Now().UTC().UnixNano())
		if renErr := os.Rename(p, backup); renErr != nil {
			return WorkspaceNotes{}, fmt.Errorf("workspace: corrupt notes %q (backup failed: %w): %w", wsID, renErr, corruptErr)
		}
	}
	if err := atomicfile.WriteFile0600(p, encoded); err != nil {
		return WorkspaceNotes{}, fmt.Errorf("workspace: write notes %q: %w", wsID, err)
	}
	return cur, nil
}

// Clear deletes persisted notes for wsID.
func (s *NotesStore) Clear(wsID string) error {
	if s == nil {
		return nil
	}
	p, err := s.notePath(wsID)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if p == "" {
		delete(s.mem, wsID)
		return nil
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("workspace: clear notes %q: %w", wsID, err)
	}
	return nil
}

const maxWorkspaceNotesFileBytes = 256 * 1024

func readNotesFileBounded(p string) ([]byte, error) {
	raw, err := atomicfile.ReadFileNoFollow(p, maxWorkspaceNotesFileBytes)
	if err != nil {
		if strings.Contains(err.Error(), "exceeds max size") {
			return nil, fmt.Errorf("%w: notes file exceeds 256 KiB limit", ErrNotesInvalid)
		}
		return nil, err
	}
	return raw, nil
}

// Delete removes notes for wsID (intended for Registry.RegisterEvictHook).
func (s *NotesStore) Delete(wsID string) {
	_ = s.Clear(wsID)
}

func cloneWorkspaceNotes(n WorkspaceNotes) WorkspaceNotes {
	out := n
	if n.Checklist != nil {
		out.Checklist = append([]ChecklistItem(nil), n.Checklist...)
	}
	if n.Findings != nil {
		out.Findings = append([]string(nil), n.Findings...)
	}
	return out
}
