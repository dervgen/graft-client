package devenv

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCacheGC_TTLAndTieredLRU(t *testing.T) {
	dataDir := t.TempDir()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	mgr, err := NewManager(Config{
		DataDir:            dataDir,
		MaxCacheBytes:      1024, // 1 KiB budget
		CacheRetentionDays: 14,
		CacheGCInterval:    30 * time.Minute,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.EnsureLayout(); err != nil {
		t.Fatalf("EnsureLayout: %v", err)
	}

	paths := mgr.CachePaths()
	writeSized := func(dir, rel string, size int, mod time.Time) string {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, bytes.Repeat([]byte("a"), size), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := os.Chtimes(full, mod, mod); err != nil {
			t.Fatalf("chtimes: %v", err)
		}
		return full
	}

	// 1. Stale file (older than 14 days) in Bazel disk_cache -> evicted by TTL.
	staleBazel := writeSized(paths["bazel_disk_cache"], "cas/old.obj", 300, now.AddDate(0, 0, -20))
	// 2. Fresh Tier 1 files (Go gocache + C++ ccache) -> evicted first by LRU when over 1 KiB.
	freshGoBuild := writeSized(paths["go_gocache"], "00/build.a", 600, now.Add(-2*time.Hour))
	freshCcache := writeSized(paths["cpp_ccache"], "ab/obj.o", 500, now.Add(-1*time.Hour))
	// 3. Fresh Tier 3 offline store (Go gomod) -> preserved ahead of Tier 1.
	freshGomod := writeSized(paths["go_gomod"], "mod/pkg.zip", 700, now.Add(-3*time.Hour))
	// 4. Protected lock file -> never deleted.
	lockFile := writeSized(paths["bazel_disk_cache"], "active.lock", 100, now.AddDate(0, 0, -30))

	// Dry run must report reclaimable bytes without deleting files.
	dryRep, err := mgr.RunCacheGC(context.Background(), CacheGCRequest{DryRun: true})
	if err != nil {
		t.Fatalf("dry-run RunCacheGC: %v", err)
	}
	if !dryRep.DryRun || dryRep.ReclaimedBytes == 0 || dryRep.DeletedFiles == 0 {
		t.Fatalf("expected non-zero dry-run reclaim, got %+v", dryRep)
	}
	if _, err := os.Stat(staleBazel); err != nil {
		t.Fatalf("dry-run deleted staleBazel: %v", err)
	}

	// Real GC must remove staleBazel (TTL) + Tier 1 caches before touching Tier 3 gomod or lockFile.
	rep, err := mgr.RunCacheGC(context.Background(), CacheGCRequest{DryRun: false})
	if err != nil {
		t.Fatalf("apply RunCacheGC: %v", err)
	}
	if rep.AfterBytes > 1024 {
		t.Fatalf("expected after_bytes <= 1024, got %d (rep=%+v)", rep.AfterBytes, rep)
	}
	if _, err := os.Stat(staleBazel); !os.IsNotExist(err) {
		t.Fatalf("expected staleBazel deleted by TTL")
	}
	if _, err := os.Stat(freshGoBuild); !os.IsNotExist(err) {
		t.Fatalf("expected Tier 1 freshGoBuild deleted before Tier 3 gomod")
	}
	if _, err := os.Stat(freshCcache); !os.IsNotExist(err) {
		t.Fatalf("expected Tier 1 freshCcache deleted to satisfy 1 KiB budget")
	}
	if _, err := os.Stat(freshGomod); err != nil {
		t.Fatalf("expected Tier 3 freshGomod preserved: %v", err)
	}
	if _, err := os.Stat(lockFile); err != nil {
		t.Fatalf("expected protected lock file preserved: %v", err)
	}

	// Periodic GC skips if interval hasn't elapsed, then runs once clock advances.
	if _, ran, err := mgr.MaybePeriodicGC(context.Background()); err != nil || ran {
		t.Fatalf("expected MaybePeriodicGC to skip within interval, ran=%v err=%v", ran, err)
	}
	now = now.Add(31 * time.Minute)
	if _, ran, err := mgr.MaybePeriodicGC(context.Background()); err != nil || !ran {
		t.Fatalf("expected MaybePeriodicGC to run after interval, ran=%v err=%v", ran, err)
	}
}

func TestInstallToolchain_BinaryAndTarGz(t *testing.T) {
	dataDir := t.TempDir()

	bazelPayload := []byte("#!/bin/sh\necho bazel 9.3.1\n")
	bazelSum := sha256.Sum256(bazelPayload)
	bazelSHA := hex.EncodeToString(bazelSum[:])

	// Build a minimal go tar.gz archive with go/bin/go.
	var tarBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gzw)
	goScript := []byte("#!/bin/sh\necho go version go1.27.4 linux/amd64\n")
	_ = tw.WriteHeader(&tar.Header{Name: "go/bin/go", Mode: 0o755, Size: int64(len(goScript))})
	_, _ = tw.Write(goScript)
	_ = tw.Close()
	_ = gzw.Close()
	goPayload := tarBuf.Bytes()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bazel-9.3.1-linux-x86_64":
			_, _ = w.Write(bazelPayload)
		case "/go1.27.4.linux-amd64.tar.gz":
			_, _ = w.Write(goPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	mgr, err := NewManager(Config{
		DataDir:          dataDir,
		AllowLoopbackURL: true,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Reject non-allowlisted download host.
	_, err = mgr.InstallToolchain(context.Background(), InstallToolchainRequest{
		Name:      "bazel",
		Version:   "9.3.1",
		URL:       "https://evil.example.invalid/bazel",
		AllowHost: true,
	})
	if !errors.Is(err, ErrDownloadHostDenied) {
		t.Fatalf("expected ErrDownloadHostDenied, got %v", err)
	}

	// Reject checksum mismatch.
	_, err = mgr.InstallToolchain(context.Background(), InstallToolchainRequest{
		Name:      "bazel",
		Version:   "9.3.1",
		URL:       ts.URL + "/bazel-9.3.1-linux-x86_64",
		SHA256:    strings.Repeat("0", 64),
		AllowHost: true,
	})
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}

	// Install bazel binary with matching SHA-256.
	res, err := mgr.InstallToolchain(context.Background(), InstallToolchainRequest{
		Name:      "bazel",
		Version:   "9.3.1",
		URL:       ts.URL + "/bazel-9.3.1-linux-x86_64",
		SHA256:    bazelSHA,
		AllowHost: true,
	})
	if err != nil {
		t.Fatalf("InstallToolchain(bazel): %v", err)
	}
	if res.SHA256 != bazelSHA {
		t.Fatalf("sha256 = %s, want %s", res.SHA256, bazelSHA)
	}
	if bin, src := mgr.LookupBinary("bazel"); src != "managed" || bin == "" {
		t.Fatalf("expected managed bazel lookup, got bin=%q src=%q", bin, src)
	}

	// Install go tar.gz.
	goRes, err := mgr.InstallToolchain(context.Background(), InstallToolchainRequest{
		Name:      "go",
		Version:   "1.27.4",
		URL:       ts.URL + "/go1.27.4.linux-amd64.tar.gz",
		AllowHost: true,
	})
	if err != nil {
		t.Fatalf("InstallToolchain(go): %v", err)
	}
	if goRes.Version != "1.27.4" {
		t.Fatalf("go version = %q, want 1.27.4", goRes.Version)
	}

	bindDirs, pathDirs := mgr.SandboxToolchainDirs()
	if len(bindDirs) == 0 || len(pathDirs) == 0 {
		t.Fatalf("expected managed sandbox dirs, got bind=%v path=%v", bindDirs, pathDirs)
	}
}

func TestInitWorkspaceEnv_BazelRCAndGitExclude(t *testing.T) {
	dataDir := t.TempDir()
	wsDir := t.TempDir()

	// Simulate git workspace with Bazel, Go, and C++ manifests.
	if err := os.MkdirAll(filepath.Join(wsDir, ".git", "info"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	_ = os.WriteFile(filepath.Join(wsDir, ".bazelversion"), []byte("9.3.1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "MODULE.bazel"), []byte("module(name = \"demo\")\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "go.mod"), []byte("module example.com/demo\n\ngo 1.27.4\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, ".clang-format"), []byte("BasedOnStyle: Google\n"), 0o644)

	mgr, err := NewManager(Config{DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	res, err := mgr.InitWorkspaceEnv(context.Background(), InitWorkspaceRequest{
		WorkspaceID:   "ws_demo",
		WorkspaceRoot: wsDir,
		Profiles:      []string{"auto"},
		Prewarm:       false,
	})
	if err != nil {
		t.Fatalf("InitWorkspaceEnv: %v", err)
	}
	if res.BazelVersion != "9.3.1" || !res.BazelRCConfigured {
		t.Fatalf("expected bazel 9.3.1 + bazelrc configured, got %+v", res)
	}
	rcBytes, err := os.ReadFile(filepath.Join(wsDir, ".bazelrc.user"))
	if err != nil {
		t.Fatalf("read .bazelrc.user: %v", err)
	}
	rcText := string(rcBytes)
	for _, want := range []string{
		"https://bcr.bazel.build",
		"build --disk_cache=/var/lib/graft/cache/bazel/disk_cache",
		"common --repository_cache=/var/lib/graft/cache/bazel/repo_cache",
		"common --distdir=/var/lib/graft/cache/bazel/distdir",
		"build --noremote_upload_local_results",
		"common --repo_contents_cache=/tmp/bazel-repo-contents",
	} {
		if !strings.Contains(rcText, want) {
			t.Fatalf(".bazelrc.user missing %q:\n%s", want, rcText)
		}
	}

	// Host-cache mode uses direct host paths and must not inject sandbox-only overrides.
	hostWsDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(hostWsDir, "MODULE.bazel"), []byte("module(name = \"host_demo\")\n"), 0o644)
	hostMgr, err := NewManager(Config{DataDir: dataDir, UseHostCachePaths: true})
	if err != nil {
		t.Fatalf("NewManager(host): %v", err)
	}
	if _, err := hostMgr.InitWorkspaceEnv(context.Background(), InitWorkspaceRequest{
		WorkspaceID:   "ws_host_demo",
		WorkspaceRoot: hostWsDir,
		Profiles:      []string{"bazel"},
		Prewarm:       false,
	}); err != nil {
		t.Fatalf("InitWorkspaceEnv(host): %v", err)
	}
	hostRCBytes, err := os.ReadFile(filepath.Join(hostWsDir, ".bazelrc.user"))
	if err != nil {
		t.Fatalf("read host .bazelrc.user: %v", err)
	}
	hostRCText := string(hostRCBytes)
	for _, forbid := range []string{"--noremote_upload_local_results", "--repo_contents_cache=/tmp/bazel-repo-contents"} {
		if strings.Contains(hostRCText, forbid) {
			t.Fatalf("host .bazelrc.user unexpectedly contains %q:\n%s", forbid, hostRCText)
		}
	}
	if !strings.Contains(hostRCText, "common --repository_cache="+hostMgr.CacheDir()+"/bazel/repo_cache") {
		t.Fatalf("host .bazelrc.user missing host repository_cache:\n%s", hostRCText)
	}

	excludeBytes, err := os.ReadFile(filepath.Join(wsDir, ".git", "info", "exclude"))
	if err != nil {
		t.Fatalf("read .git/info/exclude: %v", err)
	}
	if !strings.Contains(string(excludeBytes), ".bazelrc.user") {
		t.Fatalf("expected .bazelrc.user in .git/info/exclude, got %q", string(excludeBytes))
	}
}

func TestWorktreeGitExcludeTarHardeningNPMLockAndPeriodicGC(t *testing.T) {
	// 1. Ensure .bazelrc.user is excluded in git worktrees where .git is a regular file.
	if gitBin, err := exec.LookPath("git"); err == nil {
		tmp := t.TempDir()
		mainRepo := filepath.Join(tmp, "main-repo")
		if err := os.MkdirAll(mainRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		runGit := func(dir string, args ...string) string {
			t.Helper()
			cmd := exec.Command(gitBin, args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=test@example.com",
			)
			out, cmdErr := cmd.CombinedOutput()
			if cmdErr != nil {
				t.Fatalf("git %v in %s failed: %v\n%s", args, dir, cmdErr, string(out))
			}
			return string(out)
		}
		runGit(mainRepo, "init", "-b", "main")
		if err := os.WriteFile(filepath.Join(mainRepo, "MODULE.bazel"), []byte("module(name=\"wt\")\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit(mainRepo, "add", "MODULE.bazel")
		runGit(mainRepo, "commit", "-m", "init")

		wtDir := filepath.Join(tmp, "session-wt")
		runGit(mainRepo, "worktree", "add", "-b", "session-1", wtDir, "HEAD")

		info, statErr := os.Stat(filepath.Join(wtDir, ".git"))
		if statErr != nil || info.IsDir() {
			t.Fatalf("expected worktree .git to be a regular file, got info=%v err=%v", info, statErr)
		}

		mgr, err := NewManager(Config{DataDir: filepath.Join(tmp, "data")})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.InitWorkspaceEnv(context.Background(), InitWorkspaceRequest{
			WorkspaceID:   "ws_wt",
			WorkspaceRoot: wtDir,
			Profiles:      []string{"bazel"},
		}); err != nil {
			t.Fatalf("InitWorkspaceEnv worktree: %v", err)
		}
		if stOut := strings.TrimSpace(runGit(wtDir, "status", "--porcelain")); stOut != "" {
			t.Fatalf("expected .bazelrc.user to be excluded from git worktree status, got %q", stOut)
		}
	}

	// 2. Root package.json must not match web/pnpm-lock.yaml as a root lockfile.
	npmWS := t.TempDir()
	_ = os.WriteFile(filepath.Join(npmWS, "package.json"), []byte(`{"name":"root"}`), 0o644)
	_ = os.MkdirAll(filepath.Join(npmWS, "web"), 0o755)
	_ = os.WriteFile(filepath.Join(npmWS, "web", "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o644)
	mgr, err := NewManager(Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	npmRoot, err := os.OpenRoot(npmWS)
	if err != nil {
		t.Fatal(err)
	}
	npmStep := mgr.prewarmNPM(context.Background(), npmRoot, npmWS, mgr.CachePaths())
	_ = npmRoot.Close()
	if npmStep.Status != "skipped" {
		t.Fatalf("expected root package.json without root lockfile to skip npm prewarm, got %+v", npmStep)
	}

	// 3. extractTarGzStripTop must reject symlink directory traversal and handle valid hardlinks.
	tarTmp := t.TempDir()
	escapeTargetDir := filepath.Join(tarTmp, "outside")
	if err := os.MkdirAll(escapeTargetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	badTar := filepath.Join(tarTmp, "escape.tar.gz")
	func() {
		f, fErr := os.Create(badTar)
		if fErr != nil {
			t.Fatal(fErr)
		}
		defer func() { _ = f.Close() }()
		gz := gzip.NewWriter(f)
		defer func() { _ = gz.Close() }()
		tw := tar.NewWriter(gz)
		defer func() { _ = tw.Close() }()
		_ = tw.WriteHeader(&tar.Header{Name: "pkg/sub", Typeflag: tar.TypeSymlink, Linkname: "../outside"})
		payload := []byte("owned")
		_ = tw.WriteHeader(&tar.Header{Name: "pkg/sub/pwn.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(payload))})
		_, _ = tw.Write(payload)
	}()
	destDir := filepath.Join(tarTmp, "dest")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := extractTarGzStripTop(badTar, destDir, false); err == nil {
		t.Fatal("expected symlink directory traversal in tar extraction to fail")
	}
	if _, err := os.Stat(filepath.Join(escapeTargetDir, "pwn.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlink traversal wrote outside destination: err=%v", err)
	}

	goodTar := filepath.Join(tarTmp, "hardlink.tar.gz")
	func() {
		f, fErr := os.Create(goodTar)
		if fErr != nil {
			t.Fatal(fErr)
		}
		defer func() { _ = f.Close() }()
		gz := gzip.NewWriter(f)
		defer func() { _ = gz.Close() }()
		tw := tar.NewWriter(gz)
		defer func() { _ = tw.Close() }()
		payload := []byte("tool-bytes")
		_ = tw.WriteHeader(&tar.Header{Name: "pkg/bin/tool1", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(payload))})
		_, _ = tw.Write(payload)
		_ = tw.WriteHeader(&tar.Header{Name: "pkg/bin/tool2", Typeflag: tar.TypeLink, Linkname: "pkg/bin/tool1"})
	}()
	goodDest := filepath.Join(tarTmp, "good-dest")
	if err := os.MkdirAll(goodDest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := extractTarGzStripTop(goodTar, goodDest, false); err != nil {
		t.Fatalf("extractTarGzStripTop hardlink failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(goodDest, "bin", "tool2")); err != nil || string(got) != "tool-bytes" {
		t.Fatalf("hardlink target content = %q, err=%v", string(got), err)
	}

	// 4. Concurrent MaybePeriodicGC calls serialize and execute at most once inside CacheGCInterval.
	gcMgr, err := NewManager(Config{
		DataDir:         t.TempDir(),
		CacheGCInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = gcMgr.EnsureLayout()
	var wg sync.WaitGroup
	var ranMu sync.Mutex
	ranCount := 0
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ran, gcErr := gcMgr.MaybePeriodicGC(context.Background())
			if gcErr != nil {
				t.Errorf("MaybePeriodicGC error: %v", gcErr)
				return
			}
			if ran {
				ranMu.Lock()
				ranCount++
				ranMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ranCount != 1 {
		t.Fatalf("expected MaybePeriodicGC to run exactly once across concurrent callers, ran %d times", ranCount)
	}
}

func TestValidateExtractedTreeRejectsEscapesAndAllowsInternalSymlink(t *testing.T) {
	goodRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(goodRoot, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goodRoot, "bin", "node"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("node", filepath.Join(goodRoot, "bin", "nodejs")); err != nil {
		t.Fatal(err)
	}
	if err := validateExtractedTree(goodRoot); err != nil {
		t.Fatalf("valid internal symlink rejected: %v", err)
	}

	absRoot := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(absRoot, "abs")); err != nil {
		t.Fatal(err)
	}
	if err := validateExtractedTree(absRoot); err == nil {
		t.Fatal("expected absolute symlink in validateExtractedTree to fail")
	}

	escRoot := t.TempDir()
	if err := os.Symlink("../../outside", filepath.Join(escRoot, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := validateExtractedTree(escRoot); err == nil {
		t.Fatal("expected relative escaping symlink in validateExtractedTree to fail")
	}

	// Verify wrapped tar -xJf error preserves exec.ErrNotFound / underlying chain.
	t.Setenv("PATH", t.TempDir())
	if err := extractTarXzStripTop(context.Background(), "/nonexistent.tar.xz", goodRoot); err == nil {
		t.Fatal("expected missing tar binary to fail")
	}
}

func TestInspectTarXzVerboseManifestRejectsTraversalAndControlChars(t *testing.T) {
	valid := strings.Join([]string{
		"-rwxr-xr-x 0/0 100 2026-01-01 00:00 clang+llvm-19.1.7/bin/clang",
		"drwxr-xr-x 0/0   0 2026-01-01 00:00 clang+llvm-19.1.7/lib/",
		"lrwxrwxrwx 0/0   0 2026-01-01 00:00 clang+llvm-19.1.7/bin/cc -> clang",
		"-rw-r--r-- 0/0 200 2026-01-01 00:00 clang+llvm-19.1.7/lib/libc++.a",
		"",
	}, "\n")
	if err := inspectTarXzVerboseManifest(valid); err != nil {
		t.Fatalf("expected valid verbose manifest accepted, got %v", err)
	}
	for _, bad := range []string{
		"",
		"-rw-r--r-- 0/0 1 2026-01-01 00:00 /etc/passwd\n",
		"-rw-r--r-- 0/0 1 2026-01-01 00:00 pkg/../outside\n",
		"-rw-r--r-- 0/0 1 2026-01-01 00:00 pkg/sub\\evil\n",
		"-rw-r--r-- 0/0 1 2026-01-01 00:00 pkg/bad\x00file\n",
		"-rw-r--r-- 0/0 1 2026-01-01 00:00 pkg/bad\x1bfile\n",
		"lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/bin/escape -> /etc/shadow\n",
		"lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/bin/rel -> ../../outside\n",
		"lrwxrwxrwx 0/0 0 2026-01-01 00:00 pkg/bin/a -> b -> ../outside\n",
		"hrw-r--r-- 0/0 0 2026-01-01 00:00 pkg/bin/hard link to ../outside\n",
		"crw-rw-rw- 0/0 1,3 2026-01-01 00:00 pkg/dev/null\n",
		"-rw-r--r-- 0/0 2147483649 2026-01-01 00:00 pkg/huge.bin\n",
		"-rw-r--r-- 0/0 -1 2026-01-01 00:00 pkg/neg.bin\n",
	} {
		if err := inspectTarXzVerboseManifest(bad); err == nil {
			t.Fatalf("expected inspectTarXzVerboseManifest to reject %q", bad)
		}
	}
}

func TestPinnedToolchainSHA256AndUnpinnedGuard(t *testing.T) {
	for _, tc := range []struct {
		name string
		ver  string
	}{
		{"bazel", DefaultBazelVersion},
		{"go", DefaultGoVersion},
		{"node", DefaultNodeVersion},
		{"pnpm", DefaultPnpmVersion},
		{"uv", DefaultUVVersion},
		{"llvm", DefaultLLVMVersion},
	} {
		sum, ok := PinnedToolchainSHA256(tc.name, tc.ver)
		if !ok || len(sum) != 64 || !isHexString(sum) {
			t.Fatalf("missing or malformed pinned sha256 for %s@%s: ok=%v sum=%q", tc.name, tc.ver, ok, sum)
		}
	}

	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("linux/amd64 only")
	}
	mgr, err := NewManager(Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.InstallToolchain(context.Background(), InstallToolchainRequest{
		Name:    "go",
		Version: "9.99.99",
	}); err == nil || !strings.Contains(err.Error(), "sha256 is required") {
		t.Fatalf("expected unpinned version without sha256 to be rejected, got %v", err)
	}
}

func TestValidateExtractedTreeRejectsChainedSymlinkLoopAndDanglingEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink validation")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(root, "a", "up")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("up/../outside", filepath.Join(root, "a", "esc")); err != nil {
		t.Fatal(err)
	}
	if err := validateExtractedTree(root); err == nil {
		t.Fatal("expected dangling chained symlink escape to fail")
	}
	loopRoot := t.TempDir()
	if err := os.Symlink("b", filepath.Join(loopRoot, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", filepath.Join(loopRoot, "b")); err != nil {
		t.Fatal(err)
	}
	if err := validateExtractedTree(loopRoot); err == nil {
		t.Fatal("expected symlink loop to fail")
	}
}

func TestProbeBinaryVersionSetsTempWorkingDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script probe requires Unix")
	}
	callerDir := t.TempDir()
	binDir := t.TempDir()
	script := filepath.Join(binDir, "probe-cwd")
	if err := os.WriteFile(script, []byte("#!/bin/sh\npwd\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(callerDir)

	got := probeBinaryVersion(context.Background(), script, nil, os.Getenv("PATH"))
	if got == "" {
		t.Fatal("expected non-empty pwd output from probeBinaryVersion")
	}
	wantTmp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		wantTmp = filepath.Clean(os.TempDir())
	}
	gotResolved, err := filepath.EvalSymlinks(got)
	if err != nil {
		gotResolved = filepath.Clean(got)
	}
	if gotResolved != wantTmp {
		t.Fatalf("probeBinaryVersion cwd = %q (caller=%q), want %q", gotResolved, callerDir, wantTmp)
	}
}

func TestBuildPrewarmBwrapArgsMasksNestedSecretsAndClearsEnv(t *testing.T) {
	dataDir := t.TempDir()
	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "sub", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "sub", ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "config", "credentials.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(Config{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	args, err := mgr.buildPrewarmBwrapArgs(wsDir, wsDir, "/usr/bin/true", nil)
	if err != nil {
		t.Fatalf("buildPrewarmBwrapArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--clearenv",
		"--ro-bind /dev/null " + filepath.Clean(wsDir) + "/sub/.env",
		"--ro-bind /dev/null " + filepath.Clean(wsDir) + "/config/credentials.json",
		"--size 4096 --tmpfs " + filepath.Clean(wsDir) + "/sub/.git",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("prewarm bwrap args missing %q:\n%s", want, joined)
		}
	}
}

func TestInstallToolchainCustomURLRequiresSHA256(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("linux/amd64 only")
	}
	mgr, err := NewManager(Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.InstallToolchain(context.Background(), InstallToolchainRequest{
		Name:    "bazel",
		Version: "9.3.1",
		URL:     "https://github.com/bazelbuild/bazel/releases/download/9.3.1/bazel-9.3.1-linux-x86_64",
	}); err == nil || !strings.Contains(err.Error(), "sha256 is required") {
		t.Fatalf("expected sha256 requirement error for custom URL, got %v", err)
	}
}

func TestExtractTarGzStripTopRejectsChainedSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink validation")
	}
	tmp := t.TempDir()
	archive := filepath.Join(tmp, "chained.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	entries := []tar.Header{
		{Name: "pkg/a", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "pkg/a/s1", Typeflag: tar.TypeSymlink, Linkname: "..", Mode: 0o777},
		{Name: "pkg/a/s1/esc", Typeflag: tar.TypeSymlink, Linkname: "..", Mode: 0o777},
	}
	for i := range entries {
		if err := tw.WriteHeader(&entries[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(tmp, "dest")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := extractTarGzStripTop(archive, dest, false); err != nil {
		// Direct lexical/openroot refusal is also acceptable.
		return
	}
	if err := validateExtractedTree(dest); err == nil {
		t.Fatal("expected validateExtractedTree to reject chained symlink escape")
	}
}

func TestValidateExtractedTreeRejectsDanglingChainedSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink validation")
	}
	dest := t.TempDir()
	sub := filepath.Join(dest, "a")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(sub, "s1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("s1/../nonexistent_host_target", filepath.Join(sub, "s2")); err != nil {
		t.Fatal(err)
	}
	if err := validateExtractedTree(dest); err == nil {
		t.Fatal("expected validateExtractedTree to reject dangling chained symlink escape")
	}
}

func TestDefaultMirrorsAndEnvValidation(t *testing.T) {
	defs := DefaultMirrors()
	if len(defs.BCRURLs) != 1 || defs.BCRURLs[0] != "https://bcr.bazel.build" {
		t.Fatalf("unexpected default BCRURLs: %v", defs.BCRURLs)
	}
	if defs.GoProxy != "https://proxy.golang.org,direct" {
		t.Fatalf("unexpected default GoProxy: %q", defs.GoProxy)
	}
	if defs.NPMRegistry != "https://registry.npmjs.org" || defs.PyPIIndexURL != "https://pypi.org/simple/" {
		t.Fatalf("unexpected default NPM/PyPI registries: %+v", defs)
	}
	if defs.BazelMirrorURL != "" || defs.LLVMBaseURL != "" || defs.ToolsBaseURL != "" {
		t.Fatalf("expected optional private base URLs empty by default: %+v", defs)
	}

	// Custom valid overrides parse cleanly.
	t.Setenv("GRAFT_BCR_URLS", "https://bcr.custom.example/bcr,https://bcr.bazel.build")
	t.Setenv("GRAFT_BAZEL_MIRROR_URL", "https://bazel.custom.example/releases")
	t.Setenv("GRAFT_GOPROXY", "https://goproxy.custom.example,https://proxy.golang.org,direct")
	t.Setenv("GRAFT_NPM_REGISTRY", "https://npm.custom.example")
	t.Setenv("GRAFT_PYPI_INDEX_URL", "https://pypi.custom.example/simple/")
	t.Setenv("GRAFT_LLVM_BASE_URL", "https://llvm.custom.example")
	t.Setenv("GRAFT_TOOLS_BASE_URL", "https://tools.custom.example")
	got, err := ParseMirrorsFromEnv(false)
	if err != nil {
		t.Fatalf("ParseMirrorsFromEnv valid: %v", err)
	}
	if len(got.BCRURLs) != 2 || got.ToolsBaseURL != "https://tools.custom.example" {
		t.Fatalf("unexpected parsed mirrors: %+v", got)
	}

	// Injection / newline / non-https / userinfo must be rejected.
	for _, bad := range []string{
		"https://bcr.custom.example/bcr\ncommon --extra=1",
		"https://bcr.custom.example/bcr\n",
		"http://bcr.custom.example/bcr",
		"https://user:pass@bcr.custom.example/bcr",
		"--registry=https://evil.example",
		"https://bcr.custom.example/bcr foo",
	} {
		t.Setenv("GRAFT_BCR_URLS", bad)
		if _, err := ParseMirrorsFromEnv(false); err == nil {
			t.Fatalf("expected GRAFT_BCR_URLS=%q to be rejected", bad)
		}
	}
	t.Setenv("GRAFT_BCR_URLS", "")
	t.Setenv("GRAFT_GOPROXY", "https://goproxy.custom.example,invalid-token")
	if _, err := ParseMirrorsFromEnv(false); err == nil {
		t.Fatal("expected invalid GRAFT_GOPROXY token to be rejected")
	}
	t.Setenv("GRAFT_GOPROXY", "")

	// Download host merge and rejection of wildcards/schemes/ports/newlines.
	t.Setenv("GRAFT_ALLOWED_DOWNLOAD_HOSTS", "tools.custom.example,192.0.2.10")
	hosts, err := ParseAllowedDownloadHostsFromEnv()
	if err != nil {
		t.Fatalf("ParseAllowedDownloadHostsFromEnv valid: %v", err)
	}
	foundCustom := false
	for _, h := range hosts {
		if h == "tools.custom.example" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected merged custom host in %v", hosts)
	}
	for _, badHost := range []string{"*.custom.example", "https://custom.example", "custom.example:443", "custom.example/path", "custom.example\n"} {
		t.Setenv("GRAFT_ALLOWED_DOWNLOAD_HOSTS", badHost)
		if _, err := ParseAllowedDownloadHostsFromEnv(); err == nil {
			t.Fatalf("expected GRAFT_ALLOWED_DOWNLOAD_HOSTS=%q to be rejected", badHost)
		}
	}
}

func TestResolveDownloadCandidatesSkipsEmptyOptionalBases(t *testing.T) {
	mgr, err := NewManager(Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bazel", "go", "node", "pnpm", "uv", "llvm"} {
		cands, err := mgr.resolveDownloadCandidates(name, "1.2.3", "")
		if err != nil || len(cands) != 1 {
			t.Fatalf("resolveDownloadCandidates(%q) = (%v, %v), want 1 upstream candidate", name, cands, err)
		}
		if !strings.HasPrefix(cands[0], "https://") {
			t.Fatalf("candidate for %q is not https URL: %q", name, cands[0])
		}
	}
}

func TestNewManagerAndWriteBazelRCRejectInjection(t *testing.T) {
	if _, err := NewManager(Config{
		DataDir: t.TempDir(),
		Mirrors: MirrorConfig{BCRURLs: []string{"https://bcr.example.org\ncommon --inject=1"}},
	}); err == nil {
		t.Fatal("expected NewManager to reject newline in BCRURLs")
	}
	mgr := &Manager{cfg: Config{
		DataDir: t.TempDir(),
		Mirrors: MirrorConfig{BCRURLs: []string{"https://bcr.example.org\ncommon --inject=1"}},
	}}
	wsDir := t.TempDir()
	root, err := os.OpenRoot(wsDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := mgr.writeWorkspaceBazelRC(context.Background(), root, wsDir, "9.3.1", false); err == nil {
		t.Fatal("expected writeWorkspaceBazelRC to reject newline in BCRURLs")
	}
}

func TestCacheSubdirsExcludesExternalGomodCache(t *testing.T) {
	extGomod := t.TempDir()
	mgr := &Manager{cfg: Config{
		DataDir:       t.TempDir(),
		GomodCacheDir: extGomod,
	}}
	for _, spec := range mgr.cacheSubdirs() {
		if filepath.Clean(spec.path) == filepath.Clean(extGomod) {
			t.Fatalf("cacheSubdirs must exclude external GomodCacheDir %q", extGomod)
		}
	}
}

func TestEnsureLayoutCreatesSandboxBazelRCAndWritableCaches(t *testing.T) {
	dataDir := t.TempDir()
	mgr, err := NewManager(Config{DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.EnsureLayout(); err != nil {
		t.Fatalf("EnsureLayout: %v", err)
	}

	rcPath := filepath.Join(mgr.CacheDir(), "bazel", "sandbox.bazelrc")
	raw, err := os.ReadFile(rcPath)
	if err != nil {
		t.Fatalf("read generated sandbox.bazelrc: %v", err)
	}
	rcText := string(raw)
	for _, want := range []string{
		"common --repository_cache=/var/lib/graft/cache/bazel/repo_cache",
		"common --distdir=/var/lib/graft/cache/bazel/distdir",
		"build --disk_cache=/var/lib/graft/cache/bazel/disk_cache",
		"build --modify_execution_info=CppLink=+no-remote-cache",
		"build --copt=-ffile-compilation-dir=.",
		"build --experimental_inmemory_dotd_files",
	} {
		if !strings.Contains(rcText, want) {
			t.Fatalf("sandbox.bazelrc missing %q:\n%s", want, rcText)
		}
	}

	// Operator-customized sandbox.bazelrc must never be overwritten.
	custom := "# custom operator rc\nbuild --jobs=4\n"
	if err := os.WriteFile(rcPath, []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureSandboxBazelRC(); err != nil {
		t.Fatalf("EnsureSandboxBazelRC(existing): %v", err)
	}
	after, err := os.ReadFile(rcPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != custom {
		t.Fatalf("EnsureSandboxBazelRC overwrote custom rc: got %q, want %q", string(after), custom)
	}

	// Verify SandboxCacheMounts writable vs read-only contract.
	writableByEnv := make(map[string]bool)
	for _, m := range mgr.SandboxCacheMounts() {
		writableByEnv[m.EnvVar] = m.Writable
	}
	for _, env := range []string{"GOCACHE", "GOLANGCI_LINT_CACHE", "BAZEL_DISK_CACHE"} {
		if !writableByEnv[env] {
			t.Fatalf("expected %s mount to be writable", env)
		}
	}
	for _, env := range []string{"BAZEL_REPOSITORY_CACHE", "BAZEL_DISTDIR", "BAZELISK_HOME"} {
		if writableByEnv[env] {
			t.Fatalf("expected %s mount to remain read-only", env)
		}
	}

	// Verify go_golangci_lint is registered in Tier 1 cacheSubdirs.
	foundLintTier1 := false
	for _, spec := range mgr.cacheSubdirs() {
		if spec.category == "go" && spec.tier == 1 && filepath.Base(spec.path) == "golangci-lint" {
			foundLintTier1 = true
		}
	}
	if !foundLintTier1 {
		t.Fatalf("expected go_golangci_lint in Tier 1 cacheSubdirs")
	}
	for _, key := range HostPrewarmCacheKeys() {
		if key == "go_gocache" || key == "go_golangci_lint" {
			t.Fatalf("persistent bwrap Go cache %q must not be listed as host-only in HostPrewarmCacheKeys", key)
		}
	}
}

func TestEnsureSandboxBazelRCConcurrentSafety(t *testing.T) {
	mgr, err := NewManager(Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rcErr := mgr.EnsureSandboxBazelRC(); rcErr != nil {
				errs <- rcErr
			}
		}()
	}
	wg.Wait()
	close(errs)
	for rcErr := range errs {
		t.Fatalf("concurrent EnsureSandboxBazelRC failed: %v", rcErr)
	}
	rcPath := filepath.Join(mgr.CacheDir(), "bazel", "sandbox.bazelrc")
	raw, err := os.ReadFile(rcPath)
	if err != nil || !strings.Contains(string(raw), "build --disk_cache=") {
		t.Fatalf("unexpected sandbox.bazelrc after concurrent init: err=%v content=%q", err, string(raw))
	}
}
