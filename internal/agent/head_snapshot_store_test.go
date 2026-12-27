package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/solum/core/gitx"
)

func initTestGitRepo(t *testing.T) (repoDir, sha1 string) {
	t.Helper()
	ctx := context.Background()
	repoDir = t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		res, err := gitx.Run(ctx, gitx.Options{
			Dir:         repoDir,
			StdoutLimit: 64 * 1024,
			StderrLimit: 64 * 1024,
		}, args...)
		if err != nil {
			t.Fatalf("git %v failed: %v (stderr: %s)", args, err, res.Stderr)
		}
		return res.Stdout
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	runGit("add", "hello.txt")
	runGit("commit", "-m", "init v1")
	res, err := gitx.Run(ctx, gitx.Options{Dir: repoDir, StdoutLimit: 4096, StderrLimit: 4096}, "rev-parse", "HEAD")
	if err != nil {
		t.Fatalf("rev-parse HEAD: %v", err)
	}
	return repoDir, trimSpace(res.Stdout)
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}

func makeSnapshotsWritableOnCleanup(t *testing.T, layout *SandboxLayout) {
	t.Helper()
	t.Cleanup(func() {
		if layout == nil || layout.HeadsDir == "" {
			return
		}
		_ = filepath.WalkDir(layout.HeadsDir, func(path string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(path, 0o700) //nolint:gosec // test cleanup restoring owner write bit on 0555 snapshot dirs before TempDir RemoveAll
			}
			return nil
		})
	})
}

func TestSandboxLayoutCreationAndValidation(t *testing.T) {
	dataDir := t.TempDir()
	layout, err := EnsureSandboxLayout(dataDir)
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	for _, dir := range []string{layout.Root, layout.MirrorsDir, layout.HeadsDir, layout.WorkdirsDir, layout.TrashDir} {
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			t.Fatalf("expected directory %q to exist: %v", dir, err)
		}
	}
	root, err := layout.OpenRoot()
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	_ = root.Close()

	if _, err := layout.HeadSnapshotDir("../escape", "abcdef1"); !errors.Is(err, ErrSandboxInvalid) {
		t.Fatalf("expected ErrSandboxInvalid for escape alias, got %v", err)
	}
	if _, err := layout.HeadSnapshotDir("graft-common", "not-a-sha!"); !errors.Is(err, ErrSandboxInvalid) {
		t.Fatalf("expected ErrSandboxInvalid for bad sha, got %v", err)
	}
	if _, err := layout.MirrorPath("graft-common"); err != nil {
		t.Fatalf("MirrorPath: %v", err)
	}
	if _, err := layout.TrashPath("wd_1234567890ab.patch.gz"); err != nil {
		t.Fatalf("TrashPath: %v", err)
	}
	if _, err := layout.TrashPath("../bad"); !errors.Is(err, ErrSandboxInvalid) {
		t.Fatalf("expected ErrSandboxInvalid for escape trash name, got %v", err)
	}
}

func TestHeadSnapshotStoreImmutableRefreshAndRefCountGC(t *testing.T) {
	ctx := context.Background()
	repoDir, sha1 := initTestGitRepo(t)
	layout, err := EnsureSandboxLayout(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	makeSnapshotsWritableOnCleanup(t, layout)
	store, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }

	// Materialize sha1 snapshot.
	snap1, err := store.EnsureSnapshot(ctx, "demo", "dervgen/demo", repoDir, "")
	if err != nil {
		t.Fatalf("EnsureSnapshot(sha1): %v", err)
	}
	if snap1.SHA != sha1 {
		t.Fatalf("snap1.SHA = %q, want %q", snap1.SHA, sha1)
	}
	data1, err := os.ReadFile(filepath.Join(snap1.Root, "hello.txt"))
	if err != nil || string(data1) != "v1\n" {
		t.Fatalf("read snap1 hello.txt = (%q, %v)", string(data1), err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := os.WriteFile(filepath.Join(snap1.Root, "mutate.txt"), []byte("nope"), 0o600); err == nil {
			t.Fatal("expected write to read-only head snapshot to fail")
		}
	}

	// Repeated EnsureSnapshot for same SHA creates zero new directories.
	entriesBefore, err := os.ReadDir(filepath.Join(layout.HeadsDir, "demo"))
	if err != nil {
		t.Fatalf("ReadDir heads/demo: %v", err)
	}
	snap1Again, err := store.EnsureSnapshot(ctx, "demo", "dervgen/demo", repoDir, sha1)
	if err != nil {
		t.Fatalf("EnsureSnapshot(sha1 again): %v", err)
	}
	if snap1Again.Root != snap1.Root {
		t.Fatalf("expected identical snapshot root, got %q vs %q", snap1Again.Root, snap1.Root)
	}
	entriesAfter, err := os.ReadDir(filepath.Join(layout.HeadsDir, "demo"))
	if err != nil || len(entriesAfter) != len(entriesBefore) {
		t.Fatalf("expected zero new dirs on repeated read: before=%d after=%d err=%v", len(entriesBefore), len(entriesAfter), err)
	}

	// Acquire a reference on sha1 (simulating an active job / worktree).
	if _, err := store.AcquireRef("demo", sha1); err != nil {
		t.Fatalf("AcquireRef(sha1): %v", err)
	}

	// Advance upstream repo to sha2 and refresh HEAD.
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatalf("write v2: %v", err)
	}
	if _, err := gitx.Run(ctx, gitx.Options{Dir: repoDir, StdoutLimit: 4096, StderrLimit: 4096}, "commit", "-am", "v2"); err != nil {
		t.Fatalf("commit v2: %v", err)
	}
	now = now.Add(5 * time.Minute)
	snap2, err := store.EnsureSnapshot(ctx, "demo", "dervgen/demo", repoDir, "")
	if err != nil {
		t.Fatalf("EnsureSnapshot(sha2): %v", err)
	}
	if snap2.SHA == sha1 || snap2.Root == snap1.Root {
		t.Fatalf("expected new SHA snapshot dir, got %+v", snap2)
	}
	// Verify current flipped to sha2 while sha1 stays 100% intact.
	cur, ok := store.CurrentSnapshot("demo")
	if !ok || cur.SHA != snap2.SHA {
		t.Fatalf("CurrentSnapshot = (%+v, %v), want %q", cur, ok, snap2.SHA)
	}
	data1Still, err := os.ReadFile(filepath.Join(snap1.Root, "hello.txt"))
	if err != nil || string(data1Still) != "v1\n" {
		t.Fatalf("old sha1 snapshot must remain untouched: (%q, %v)", string(data1Still), err)
	}
	data2, err := os.ReadFile(filepath.Join(snap2.Root, "hello.txt"))
	if err != nil || string(data2) != "v2\n" {
		t.Fatalf("new sha2 snapshot content = (%q, %v)", string(data2), err)
	}

	// While sha1 has RefCount == 1, PruneSnapshots must NOT reclaim it.
	now = now.Add(2 * time.Hour)
	pruned, _, err := store.PruneSnapshots(now, 30*time.Minute, false)
	if err != nil || len(pruned) != 0 {
		t.Fatalf("expected 0 pruned while RefCount>0, got %d err=%v", len(pruned), err)
	}

	// Release ref, advance clock past idleTTL, reload store from disk, and prune.
	if _, err := store.ReleaseRef("demo", sha1); err != nil {
		t.Fatalf("ReleaseRef(sha1): %v", err)
	}
	reloaded, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("reload NewHeadSnapshotStore: %v", err)
	}
	now = now.Add(45 * time.Minute)
	reloaded.now = func() time.Time { return now }
	pruned, reclaimed, err := reloaded.PruneSnapshots(now, 30*time.Minute, false)
	if err != nil {
		t.Fatalf("PruneSnapshots: %v", err)
	}
	if len(pruned) != 1 || pruned[0].SHA != sha1 || reclaimed <= 0 {
		t.Fatalf("expected sha1 to be pruned with reclaimed>0, got pruned=%+v reclaimed=%d", pruned, reclaimed)
	}
	if _, err := os.Stat(snap1.Root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected pruned snapshot dir %q to be deleted, stat err=%v", snap1.Root, err)
	}
	if _, ok := reloaded.CurrentSnapshot("demo"); !ok {
		t.Fatal("current snapshot sha2 must remain intact after pruning sha1")
	}
}

func TestHeadSnapshotStoreConcurrentAccessAndSortedLocks(t *testing.T) {
	ctx := context.Background()
	repoDir, sha1 := initTestGitRepo(t)
	layout, err := EnsureSandboxLayout(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureSandboxLayout: %v", err)
	}
	makeSnapshotsWritableOnCleanup(t, layout)
	store, err := NewHeadSnapshotStore(layout)
	if err != nil {
		t.Fatalf("NewHeadSnapshotStore: %v", err)
	}

	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec, err := store.EnsureSnapshot(ctx, "demo", "dervgen/demo", repoDir, sha1)
			if err != nil {
				t.Errorf("concurrent EnsureSnapshot: %v", err)
				return
			}
			if _, err := store.AcquireRef("demo", rec.SHA); err != nil {
				t.Errorf("AcquireRef: %v", err)
				return
			}
			unlock := store.LockRepos("repo-b", "repo-a", "repo-b")
			unlock()
			unlock()
			if _, err := store.ReleaseRef("demo", rec.SHA); err != nil {
				t.Errorf("ReleaseRef: %v", err)
			}
		}()
	}
	wg.Wait()

	rec, ok := store.GetSnapshot("demo", sha1)
	if !ok || rec.RefCount != 0 {
		t.Fatalf("expected final RefCount=0, got (%+v, %v)", rec, ok)
	}
}
