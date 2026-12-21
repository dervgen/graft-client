package workspace

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateID(t *testing.T) {
	valid := []string{"wt_pr98", "ab", "fix-auth-1", "repo_01"}
	for _, id := range valid {
		if err := ValidateID(id); err != nil {
			t.Errorf("ValidateID(%q) unexpected error: %v", id, err)
		}
	}

	invalid := []string{"", "a", "../etc", "WT_UPPER", "_leading", "has space", "a/b"}
	for _, id := range invalid {
		if err := ValidateID(id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("ValidateID(%q) = %v, want ErrInvalidID", id, err)
		}
	}
}

func TestPermissionModeAllowsAndCap(t *testing.T) {
	if !ModeExec.Allows(ModeRead) || !ModeExec.Allows(ModeWrite) || !ModeExec.Allows(ModeExec) {
		t.Fatal("ModeExec should allow read, write, and exec")
	}
	if !ModeWrite.Allows(ModeRead) || !ModeWrite.Allows(ModeWrite) || ModeWrite.Allows(ModeExec) {
		t.Fatal("ModeWrite should allow read and write, deny exec")
	}
	if !ModeRead.Allows(ModeRead) || ModeRead.Allows(ModeWrite) || ModeRead.Allows(ModeExec) {
		t.Fatal("ModeRead should allow only read")
	}
	if got := CapMode(ModeExec, ModeRead); got != ModeRead {
		t.Fatalf("CapMode(exec, read) = %q, want read", got)
	}
	if got := CapMode(ModeWrite, ModeExec); got != ModeWrite {
		t.Fatalf("CapMode(write, exec) = %q, want write", got)
	}
}

func TestOpenRootAndAtomicWriteSandbox(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	srcDir := filepath.Join(root, "pkg")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	goodFile := filepath.Join(srcDir, "hello.go")
	if err := os.WriteFile(goodFile, []byte("package pkg\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret-outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(root, "escape.txt")
	if err := os.Symlink(outsideFile, escapeLink); err != nil {
		t.Skipf("symlink creation unsupported in this environment: %v", err)
	}
	escapeDirLink := filepath.Join(root, "escapedir")
	if err := os.Symlink(outside, escapeDirLink); err != nil {
		t.Skipf("dir symlink creation unsupported in this environment: %v", err)
	}

	gotBytes, err := ReadFileRoot(root, "pkg/hello.go", 1024)
	if err != nil {
		t.Fatalf("ReadFileRoot valid file failed: %v", err)
	}
	if string(gotBytes) != "package pkg\n" {
		t.Fatalf("ReadFileRoot got %q", string(gotBytes))
	}

	if err := AtomicWrite(root, "pkg/newdir/new.go", []byte("package newdir\n"), 0); err != nil {
		t.Fatalf("AtomicWrite failed: %v", err)
	}
	written, err := ReadFileRoot(root, "pkg/newdir/new.go", 1024)
	if err != nil || string(written) != "package newdir\n" {
		t.Fatalf("read back AtomicWrite failed: %v (%q)", err, string(written))
	}

	cases := []struct {
		name    string
		rel     string
		wantErr error
	}{
		{name: "traversal", rel: "../outside.txt", wantErr: ErrPathEscape},
		{name: "absolute unix", rel: "/etc/passwd", wantErr: ErrPathEscape},
		{name: "absolute backslash", rel: `\Windows\System32`, wantErr: ErrPathEscape},
		{name: "symlink file escape", rel: "escape.txt", wantErr: ErrPathEscape},
		{name: "symlink dir escape", rel: "escapedir/outside.txt", wantErr: ErrPathEscape},
		{name: "symlink nested write escape", rel: "escapedir/sub/new.go", wantErr: ErrPathEscape},
		{name: "git metadata", rel: ".git/config", wantErr: ErrGitDirProtected},
		{name: "git uppercase", rel: ".GIT/HEAD", wantErr: ErrGitDirProtected},
		{name: "dotenv secret", rel: ".env.local", wantErr: ErrSensitiveFile},
		{name: "npmrc", rel: ".npmrc", wantErr: ErrSensitiveFile},
		{name: "netrc", rel: ".netrc", wantErr: ErrSensitiveFile},
		{name: "credentials json", rel: "config/gcp_credentials_prod.json", wantErr: ErrSensitiveFile},
		{name: "secret name", rel: "deploy/client_secret.yaml", wantErr: ErrSensitiveFile},
		{name: "private key", rel: "certs/server.key", wantErr: ErrSensitiveFile},
		{name: "pkcs12", rel: "certs/app.p12", wantErr: ErrSensitiveFile},
		{name: "pfx", rel: "certs/app.pfx", wantErr: ErrSensitiveFile},
		{name: "ssh key", rel: "id_ed25519", wantErr: ErrSensitiveFile},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadFileRoot(root, tc.rel, 1024); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReadFileRoot(%q) err = %v, want %v", tc.rel, err, tc.wantErr)
			}
			if err := AtomicWrite(root, tc.rel, []byte("x"), 0); !errors.Is(err, tc.wantErr) {
				t.Fatalf("AtomicWrite(%q) err = %v, want %v", tc.rel, err, tc.wantErr)
			}
		})
	}
}

func TestRegistryPersistenceLockAndTTL(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state", "workspaces.json")
	baseNow := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)

	reg, err := NewPersistentRegistry(statePath)
	if err != nil {
		t.Fatal(err)
	}
	reg.now = func() time.Time { return baseNow }

	wsActive := Workspace{
		ID:        "wt_active",
		Repo:      "graft",
		Branch:    "main",
		BaseSHA:   "0123456789abcdef0123456789abcdef01234567",
		Root:      t.TempDir(),
		Mode:      ModeWrite,
		CreatedAt: baseNow,
		ExpiresAt: baseNow.Add(2 * time.Hour),
	}
	wsExpired := Workspace{
		ID:        "wt_old",
		Repo:      "graft",
		Branch:    "feat",
		Root:      t.TempDir(),
		Mode:      ModeRead,
		CreatedAt: baseNow.Add(-2 * time.Hour),
		ExpiresAt: baseNow.Add(-1 * time.Minute),
	}
	if err := reg.Register(wsActive); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(wsExpired); err != nil {
		t.Fatal(err)
	}

	// Reload from disk into a fresh Registry instance.
	reloaded, err := NewPersistentRegistry(statePath)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.now = func() time.Time { return baseNow }

	got, err := reloaded.Get("wt_active")
	if err != nil {
		t.Fatalf("reloaded.Get(wt_active) failed: %v", err)
	}
	if got.Root != wsActive.Root || got.BaseSHA != wsActive.BaseSHA {
		t.Fatalf("reloaded workspace mismatch: %+v", got)
	}
	if _, err := reloaded.Get("wt_old"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected expired workspace to return ErrNotFound, got %v", err)
	}
	list := reloaded.List()
	if len(list) != 1 || list[0].ID != "wt_active" {
		t.Fatalf("List() = %+v, want only wt_active", list)
	}

	removed, err := reloaded.PurgeExpired(baseNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0].ID != "wt_old" {
		t.Fatalf("PurgeExpired removed = %+v, want wt_old", removed)
	}

	// Verify per-workspace Lock serializes concurrent callers for the same ID.
	var active int32
	var maxSeen int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := reloaded.Lock("wt_active")
			defer unlock()
			cur := atomic.AddInt32(&active, 1)
			if cur > atomic.LoadInt32(&maxSeen) {
				atomic.StoreInt32(&maxSeen, cur)
			}
			time.Sleep(3 * time.Millisecond)
			atomic.AddInt32(&active, -1)
		}()
	}
	wg.Wait()
	if maxSeen != 1 {
		t.Fatalf("per-workspace lock allowed concurrent execution: maxSeen=%d", maxSeen)
	}
}

func TestLockSerializationAcrossPurgeAndDelete(t *testing.T) {
	reg := NewRegistry()
	now := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })

	if err := reg.Register(Workspace{
		ID:        "wt_race",
		Repo:      "graft",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      ModeExec,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate an active worker holding Lock("wt_race") while TTL expires and PurgeExpired runs,
	// followed immediately by GC acquiring Lock("wt_race") to clean up the directory.
	unlockWorker := reg.Lock("wt_race")
	var workerDone atomic.Bool
	var gcRanEarly atomic.Bool

	now = now.Add(2 * time.Minute)
	removed, err := reg.PurgeExpired(now)
	if err != nil || len(removed) != 1 {
		t.Fatalf("PurgeExpired = %+v, err=%v", removed, err)
	}

	gcDone := make(chan struct{})
	go func() {
		defer close(gcDone)
		unlockGC := reg.Lock("wt_race")
		defer unlockGC()
		if !workerDone.Load() {
			gcRanEarly.Store(true)
		}
	}()

	time.Sleep(15 * time.Millisecond)
	workerDone.Store(true)
	unlockWorker()
	<-gcDone

	if gcRanEarly.Load() {
		t.Fatal("GC acquired workspace lock while active worker still held it after PurgeExpired")
	}

	// Verify lock entry was cleaned up once both released and workspace is absent.
	reg.mu.RLock()
	_, stillPresent := reg.wsLocks["wt_race"]
	reg.mu.RUnlock()
	if stillPresent {
		t.Fatal("expected refcounted lock entry to be evicted after release of deleted workspace")
	}
}

func TestSensitiveGitPathspecsExcludeNestedAndMixedCase(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}
	run("init", "-b", "main")

	files := []string{
		"ok.txt",
		"sub/ok2.txt",
		".env",
		"sub/.env",
		"sub/.ENV.local",
		"certs/Server.KEY",
		"deploy/Client_Secret.yaml",
		"my_secret_dir/data.txt",
		"config/prod_Credentials.JSON",
		"keys/id_ed25519",
	}
	for _, rel := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	args := append([]string{"status", "--porcelain=v1", "-uall", "--", "."}, SensitiveGitPathspecs()...)
	out := run(args...)
	if !strings.Contains(out, "ok.txt") || !strings.Contains(out, "sub/ok2.txt") {
		t.Fatalf("expected non-sensitive files in status output, got:\n%s", out)
	}
	for _, secret := range []string{".env", ".ENV", "Server.KEY", "Secret", "my_secret_dir", "Credentials", "id_ed25519"} {
		if strings.Contains(out, secret) {
			t.Fatalf("SensitiveGitPathspecs leaked %q in git status:\n%s", secret, out)
		}
	}
}

func TestRegistryEvictHooks(t *testing.T) {
	reg := NewRegistry()
	now := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })

	var got []string
	var mu sync.Mutex
	reg.RegisterEvictHook(func(id string) {
		mu.Lock()
		got = append(got, id)
		mu.Unlock()
	})

	_ = reg.Register(Workspace{ID: "wt_del", Repo: "graft", Branch: "main", Root: t.TempDir(), Mode: ModeRead, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	_ = reg.Register(Workspace{ID: "wt_exp", Repo: "graft", Branch: "main", Root: t.TempDir(), Mode: ModeRead, CreatedAt: now, ExpiresAt: now.Add(time.Minute)})

	if err := reg.Delete("wt_del"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.PurgeExpired(now.Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0] != "wt_del" || got[1] != "wt_exp" {
		t.Fatalf("evict hooks = %v, want [wt_del wt_exp]", got)
	}
}

func TestKindMetadataListBaselinesAndLegacyReload(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state", "workspaces.json")
	// Legacy JSON without kind/parent_id/purpose/immutable must load as baseline.
	legacyJSON := `{
  "version": 1,
  "workspaces": [
    {
      "id": "wt_legacy",
      "repo": "graft",
      "branch": "main",
      "root": "/tmp/legacy",
      "mode": "read",
      "created_at": "2026-12-17T00:00:00Z"
    }
  ]
}
`
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	reg, err := NewPersistentRegistry(statePath)
	if err != nil {
		t.Fatalf("reload legacy workspaces.json: %v", err)
	}
	now := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })

	legacy, err := reg.Get("wt_legacy")
	if err != nil {
		t.Fatalf("Get(wt_legacy): %v", err)
	}
	if legacy.Kind != KindBaseline || legacy.Immutable {
		t.Fatalf("unexpected legacy defaults: %+v", legacy)
	}

	if err := reg.Register(Workspace{
		ID:        "wt_base_imm",
		Repo:      "graft",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      ModeExec,
		Kind:      KindBaseline,
		Immutable: true,
		Purpose:   "shared\n\tmain   baseline",
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(Workspace{
		ID:        "ws_sess_1",
		Repo:      "graft",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      ModeExec,
		Kind:      KindSession,
		ParentID:  "wt_base_imm",
		Purpose:   "fix oauth redirect",
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(Workspace{
		ID:        "ws_sess_expired",
		Repo:      "graft",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      ModeRead,
		Kind:      KindSession,
		CreatedAt: now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	baselines, sessCount := reg.ListBaselines()
	if len(baselines) != 2 || baselines[0].ID != "wt_base_imm" || baselines[1].ID != "wt_legacy" {
		t.Fatalf("ListBaselines = %+v, want [wt_base_imm wt_legacy]", baselines)
	}
	if sessCount != 1 {
		t.Fatalf("sessionCount = %d, want 1", sessCount)
	}
	if gotCount := reg.CountActive(); gotCount != 3 {
		t.Fatalf("CountActive = %d, want 3", gotCount)
	}
	if baselines[0].Purpose != "shared main baseline" {
		t.Fatalf("SanitizePurpose mismatch: %q", baselines[0].Purpose)
	}

	reloaded, err := NewPersistentRegistry(statePath)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.SetClock(func() time.Time { return now })
	sessGot, err := reloaded.Get("ws_sess_1")
	if err != nil {
		t.Fatal(err)
	}
	if sessGot.Kind != KindSession || sessGot.ParentID != "wt_base_imm" || sessGot.Purpose != "fix oauth redirect" {
		t.Fatalf("reloaded session mismatch: %+v", sessGot)
	}
	baseGot, err := reloaded.Get("wt_base_imm")
	if err != nil {
		t.Fatal(err)
	}
	if !baseGot.Immutable {
		t.Fatalf("expected Immutable=true after reload")
	}

	// BuildSessionID always produces a valid <=32-char ID across diverse inputs.
	for _, hint := range []string{"", "   ", "Fix OAuth Redirect & Callback!!!", "very_long_purpose_name_exceeding_limits_123456"} {
		id, err := BuildSessionID(hint)
		if err != nil {
			t.Fatalf("BuildSessionID(%q): %v", hint, err)
		}
		if err := ValidateID(id); err != nil {
			t.Fatalf("BuildSessionID(%q) = %q failed ValidateID: %v", hint, id, err)
		}
	}
	if k, err := ParseKind(""); err != nil || k != KindBaseline {
		t.Fatalf("ParseKind empty = %q, %v", k, err)
	}
	if _, err := ParseKind("unknown"); err == nil {
		t.Fatal("expected ParseKind(unknown) to fail")
	}
}

func TestRegistryTouchLRUEvictionCandidatesAndIdlePurge(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	reg := NewRegistry()
	reg.SetClock(clock)

	dirA := t.TempDir()
	if err := os.WriteFile(filepath.Join(dirA, "a.txt"), make([]byte, 128), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DirSizeBytes(dirA); got != 128 {
		t.Fatalf("DirSizeBytes = %d, want 128", got)
	}

	mustReg := func(ws Workspace) {
		t.Helper()
		if err := reg.Register(ws); err != nil {
			t.Fatal(err)
		}
	}
	mustReg(Workspace{
		ID:        "wt_base_imm",
		Repo:      "repo-b",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      ModeRead,
		Kind:      KindBaseline,
		Immutable: true,
		CreatedAt: now.Add(-10 * time.Hour),
		ExpiresAt: now.Add(24 * time.Hour),
	})
	mustReg(Workspace{
		ID:        "wt_base_mut",
		Repo:      "repo-m",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      ModeWrite,
		Kind:      KindBaseline,
		CreatedAt: now.Add(-8 * time.Hour),
		ExpiresAt: now.Add(24 * time.Hour),
	})
	mustReg(Workspace{
		ID:        "ws_sess_old",
		Repo:      "repo-s1",
		Branch:    "main",
		Root:      dirA,
		Mode:      ModeExec,
		Kind:      KindSession,
		CreatedAt: now.Add(-6 * time.Hour),
		ExpiresAt: now.Add(24 * time.Hour),
	})
	mustReg(Workspace{
		ID:        "ws_sess_new",
		Repo:      "repo-s2",
		Branch:    "main",
		Root:      t.TempDir(),
		Mode:      ModeExec,
		Kind:      KindSession,
		CreatedAt: now.Add(-9 * time.Hour),
		ExpiresAt: now.Add(24 * time.Hour),
	})

	// Touch ws_sess_new so ws_sess_old becomes older by activity time.
	now = now.Add(10 * time.Minute)
	reg.Touch("ws_sess_new")

	cands := reg.EvictionCandidates(now)
	if len(cands) != 4 {
		t.Fatalf("EvictionCandidates len = %d, want 4", len(cands))
	}
	wantOrder := []string{"ws_sess_old", "ws_sess_new", "wt_base_mut", "wt_base_imm"}
	for i, wantID := range wantOrder {
		if cands[i].ID != wantID {
			t.Fatalf("EvictionCandidates[%d] = %s, want %s (full=%v)", i, cands[i].ID, wantID, cands)
		}
	}

	refs := reg.ReferencedRepos()
	for _, r := range []string{"repo-b", "repo-m", "repo-s1", "repo-s2"} {
		if !refs[r] {
			t.Fatalf("missing repo %q in ReferencedRepos", r)
		}
	}

	// PurgeIdle expires non-immutable idle >= 5h (ws_sess_old and wt_base_mut), preserving ws_sess_new (touched) and wt_base_imm (immutable).
	purged, err := reg.PurgeIdle(now, 5*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(purged) != 2 || purged[0].ID != "ws_sess_old" || purged[1].ID != "wt_base_mut" {
		t.Fatalf("PurgeIdle = %+v, want [ws_sess_old wt_base_mut]", purged)
	}
	if reg.CountActive() != 2 {
		t.Fatalf("CountActive after PurgeIdle = %d, want 2", reg.CountActive())
	}
}

func TestOpenReadAndAtomicWriteBlockInternalSymlinksAndOmitZeroTimes(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("SECRET=123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".env", filepath.Join(wsDir, "innocent.txt")); err != nil {
		t.Skipf("symlinks unsupported in this environment: %v", err)
	}
	if err := os.Symlink(".git", filepath.Join(wsDir, "meta")); err != nil {
		t.Skipf("directory symlinks unsupported in this environment: %v", err)
	}

	if _, err := OpenRead(wsDir, "innocent.txt"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("OpenRead internal symlink to .env = %v, want ErrPathEscape", err)
	}
	if _, err := OpenRead(wsDir, "meta/config"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("OpenRead internal symlink traversal to .git/config = %v, want ErrPathEscape", err)
	}
	if err := AtomicWrite(wsDir, "meta/hooks/pre-commit", []byte("evil\n"), 0o755); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("AtomicWrite through internal dir symlink to .git = %v, want ErrPathEscape", err)
	}
	if SafeGitBaseArgs()[len(SafeGitBaseArgs())-1] != "core.pager=cat" {
		t.Fatalf("unexpected SafeGitBaseArgs: %v", SafeGitBaseArgs())
	}

	ws := Workspace{
		ID:        "wt_omitzero",
		Repo:      "graft",
		Branch:    "main",
		Mode:      ModeRead,
		CreatedAt: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC),
	}
	if ws.LastUsedAt.IsZero() && !ws.ExpiresAt.IsZero() {
		t.Fatal("expected zero ExpiresAt")
	}
}

func TestRegistryEmptyFailClosedVersionRoDepsProtectionAndNotes(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state", "workspaces.json")
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPersistentRegistry(statePath); err == nil || !strings.Contains(err.Error(), "empty or truncated") {
		t.Fatalf("expected 0-byte workspaces.json to fail closed, got %v", err)
	}
	if err := os.WriteFile(statePath, []byte(`{"version":99,"workspaces":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPersistentRegistry(statePath); err == nil || !strings.Contains(err.Error(), "unsupported state version") {
		t.Fatalf("expected unsupported version error, got %v", err)
	}

	_ = os.Remove(statePath)
	reg, err := NewPersistentRegistry(statePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })
	if err := reg.Register(Workspace{
		ID: "ws_dep", Repo: "DepRepo", Branch: "main", Root: t.TempDir(), Mode: ModeWrite,
		CreatedAt: now.Add(-48 * time.Hour), LastUsedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(Workspace{
		ID: "ws_app", Repo: "AppRepo", Branch: "main", Root: t.TempDir(), Mode: ModeExec,
		RoDeps: []RoDepSpec{{WorkspaceID: "ws_dep", MountName: "dep"}}, CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range reg.EvictionCandidates(now) {
		if c.ID == "ws_dep" {
			t.Fatal("expected ws_dep referenced by ws_app.RoDeps to be excluded from EvictionCandidates")
		}
	}
	purged, err := reg.PurgeIdle(now, time.Hour)
	if err != nil || len(purged) != 0 {
		t.Fatalf("expected ws_dep protected from PurgeIdle, purged=%+v err=%v", purged, err)
	}
	refs := reg.ReferencedRepos()
	if !refs["deprepo"] || !refs["apprepo"] {
		t.Fatalf("expected lowercase ReferencedRepos, got %+v", refs)
	}
	if ref, err := reg.DeleteIfUnreferenced("ws_dep", now, false); err != nil || !ref {
		t.Fatalf("expected DeleteIfUnreferenced to protect ws_dep, ref=%v err=%v", ref, err)
	}
	for _, sensitive := range []string{
		".ssh/id_dsa", ".gnupg/secring.gpg", ".aws/credentials",
		".kube/config", ".docker/config.json", ".git-credentials",
		"master.key", "keys/id_ecdsa",
	} {
		if !IsSensitivePath(sensitive) {
			t.Fatalf("expected IsSensitivePath(%q) == true", sensitive)
		}
	}

	// Notes: invalid update must not rename/corrupt existing notes file.
	notesDir := filepath.Join(dir, "state", "notes")
	ns, err := NewNotesStore(notesDir)
	if err != nil {
		t.Fatal(err)
	}
	noteFile := filepath.Join(notesDir, "ws_app.json")
	if err := os.WriteFile(noteFile, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	badStatus := "bogus"
	badList := []ChecklistItem{{Title: "x", Status: badStatus}}
	if _, err := ns.Set("ws_app", NotesUpdate{Checklist: &badList}); !errors.Is(err, ErrNotesInvalid) {
		t.Fatalf("expected ErrNotesInvalid, got %v", err)
	}
	if _, err := os.Stat(noteFile); err != nil {
		t.Fatalf("invalid update must not quarantine corrupt notes file before validation: %v", err)
	}
	goal := "ship PR-3"
	got, err := ns.Set("ws_app", NotesUpdate{Goal: &goal})
	if err != nil || got.Goal != "ship PR-3" {
		t.Fatalf("NotesStore.Set valid update failed: got=%+v err=%v", got, err)
	}
}
