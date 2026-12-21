package workspace

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRegistryTouch_PersistsUnderContinuousActivity(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), "state", "workspaces.json")
	reg, err := NewPersistentRegistry(statePath)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	now := base
	reg.SetClock(func() time.Time { return now })

	if err := reg.Register(Workspace{
		ID:         "ws_active",
		Repo:       "demo",
		Branch:     "main",
		Root:       t.TempDir(),
		Mode:       ModeExec,
		Kind:       KindSession,
		CreatedAt:  base,
		LastUsedAt: base,
		ExpiresAt:  base.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Touch every 1 minute for 7 minutes: previously never persisted because prev advanced each minute.
	for i := 1; i <= 7; i++ {
		now = base.Add(time.Duration(i) * time.Minute)
		reg.Touch("ws_active")
	}

	reloaded, err := NewPersistentRegistry(statePath)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.SetClock(func() time.Time { return now })
	ws, err := reloaded.Get("ws_active")
	if err != nil {
		t.Fatalf("reloaded.Get: %v", err)
	}
	if !ws.LastUsedAt.After(base.Add(4 * time.Minute)) {
		t.Fatalf("expected persisted LastUsedAt >= +5m, got %v (base %v)", ws.LastUsedAt, base)
	}
}
