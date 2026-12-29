package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/gitx"
)

func initBareMirrorFixture(t *testing.T, bareDir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o750); err != nil {
		t.Fatalf("mkdir parent: %v", err)
	}
	res, err := gitx.Run(context.Background(), gitx.Options{
		StdoutLimit: 64 * 1024,
		StderrLimit: 64 * 1024,
	}, "init", "--bare", bareDir)
	if err != nil {
		t.Fatalf("git init --bare %s: %v (%s)", bareDir, err, res.Stderr)
	}
}

func TestSharedMirrorRootsConfigValidationAndRemoteLock(t *testing.T) {
	mirrorDir := t.TempDir()
	cfg := DefaultConfig()
	cfg.ConsoleURL = "https://console.example.com"
	cfg.SharedMirrorRoots = []string{mirrorDir}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("expected valid shared_mirror_roots, got %v", err)
	}

	relCfg := cfg
	relCfg.SharedMirrorRoots = []string{"relative/git-mirrors"}
	if err := ValidateConfig(relCfg); err == nil {
		t.Fatal("expected relative shared_mirror_roots to be rejected")
	}

	nulCfg := cfg
	nulCfg.SharedMirrorRoots = []string{mirrorDir + "\x00evil"}
	if err := ValidateConfig(nulCfg); err == nil {
		t.Fatal("expected NUL byte in shared_mirror_roots to be rejected")
	}

	snap := ConfigToSnapshotMap(cfg)
	if _, leaked := snap["shared_mirror_roots"]; leaked {
		t.Fatalf("ConfigToSnapshotMap must strip host shared_mirror_roots paths: %+v", snap)
	}
	if cnt, ok := snap["shared_mirror_roots_count"].(int); !ok || cnt != 1 {
		t.Fatalf("expected shared_mirror_roots_count=1, got %#v", snap["shared_mirror_roots_count"])
	}

	cfg.Capabilities.AllowRemoteConfig = true
	_, ack := ApplyRemoteConfigSync(filepath.Join(t.TempDir(), "agent.json"), cfg, 0, protocol.ConfigSyncEvent{
		Revision: 1,
		Patch: map[string]any{
			"shared_mirror_roots": []any{mirrorDir},
		},
	}, false)
	if ack.Status != "rejected" || ack.ErrorCode != string(toolspec.ErrCodeConfigImmutable) {
		t.Fatalf("expected remote patch to shared_mirror_roots rejected as immutable, got %+v", ack)
	}
}

func TestResolveSharedBareMirrorLayoutsAndSymlinkEscapeGuards(t *testing.T) {
	base := t.TempDir()
	sharedRoot := filepath.Join(base, "mirrors")
	outsideRoot := filepath.Join(base, "outside")
	if err := os.MkdirAll(sharedRoot, 0o750); err != nil {
		t.Fatalf("mkdir sharedRoot: %v", err)
	}
	if err := os.MkdirAll(outsideRoot, 0o750); err != nil {
		t.Fatalf("mkdir outsideRoot: %v", err)
	}

	// 1. Both <owner>/<repo>.git and <repo>.git exist -> <owner>/<repo>.git wins.
	ownerRepoBare := filepath.Join(sharedRoot, "acme", "alpha.git")
	flatBare := filepath.Join(sharedRoot, "alpha.git")
	initBareMirrorFixture(t, ownerRepoBare)
	initBareMirrorFixture(t, flatBare)

	got, ok := ResolveSharedBareMirror([]string{sharedRoot}, "acme", "alpha")
	wantOwner, _ := filepath.EvalSymlinks(ownerRepoBare)
	if !ok || got != wantOwner {
		t.Fatalf("expected owner/repo bare mirror %q, got (%q, %v)", wantOwner, got, ok)
	}

	// 2. Fallback to <repo>.git when <owner>/<repo>.git is absent.
	gotFlat, ok := ResolveSharedBareMirror([]string{sharedRoot}, "other", "alpha")
	wantFlat, _ := filepath.EvalSymlinks(flatBare)
	if !ok || gotFlat != wantFlat {
		t.Fatalf("expected flat bare mirror %q, got (%q, %v)", wantFlat, gotFlat, ok)
	}

	// 3. Multi-segment GitLab namespace path works.
	nestedBare := filepath.Join(sharedRoot, "group", "sub", "svc.git")
	initBareMirrorFixture(t, nestedBare)
	gotNested, ok := ResolveSharedBareMirrorForPath([]string{sharedRoot}, "group/sub/svc")
	wantNested, _ := filepath.EvalSymlinks(nestedBare)
	if !ok || gotNested != wantNested {
		t.Fatalf("expected nested bare mirror %q, got (%q, %v)", wantNested, gotNested, ok)
	}

	// 4. Reject invalid/traversal/flag segments and non-bare directories.
	for _, bad := range [][2]string{
		{"..", "alpha"},
		{"acme", ".."},
		{"acme", "-upload-pack"},
		{"", "alpha"},
		{"acme", ""},
	} {
		if p, ok := ResolveSharedBareMirror([]string{sharedRoot}, bad[0], bad[1]); ok {
			t.Fatalf("expected invalid repo (%q, %q) rejected, got %q", bad[0], bad[1], p)
		}
	}
	notBare := filepath.Join(sharedRoot, "acme", "empty.git")
	if err := os.MkdirAll(notBare, 0o750); err != nil {
		t.Fatalf("mkdir notBare: %v", err)
	}
	if p, ok := ResolveSharedBareMirror([]string{sharedRoot}, "acme", "empty"); ok {
		t.Fatalf("expected non-bare directory rejected, got %q", p)
	}
	if p, ok := ResolveSharedBareMirror([]string{"relative/mirrors"}, "acme", "alpha"); ok {
		t.Fatalf("expected relative root rejected, got %q", p)
	}

	// 5. Symlink escape guards: every symlink vector pointing outside sharedRoot must be rejected.
	externalBare := filepath.Join(outsideRoot, "secret.git")
	initBareMirrorFixture(t, externalBare)

	// 5a. Symlinked <repo>.git pointing outside root.
	symRepoLink := filepath.Join(sharedRoot, "acme", "escaped-repo.git")
	if err := os.Symlink(externalBare, symRepoLink); err != nil {
		t.Skipf("os.Symlink unavailable: %v", err)
	}
	if p, ok := ResolveSharedBareMirror([]string{sharedRoot}, "acme", "escaped-repo"); ok {
		t.Fatalf("symlinked <repo>.git escaping root must be rejected, got %q", p)
	}

	// 5b. Symlinked <owner> directory pointing outside root.
	outsideOwner := filepath.Join(outsideRoot, "ext-owner")
	initBareMirrorFixture(t, filepath.Join(outsideOwner, "beta.git"))
	if err := os.Symlink(outsideOwner, filepath.Join(sharedRoot, "sym-owner")); err != nil {
		t.Fatalf("symlink owner: %v", err)
	}
	if p, ok := ResolveSharedBareMirror([]string{sharedRoot}, "sym-owner", "beta"); ok {
		t.Fatalf("symlinked <owner> dir escaping root must be rejected, got %q", p)
	}

	// 5c. Symlinked objects directory inside an otherwise local bare repo.
	symObjBare := filepath.Join(sharedRoot, "acme", "sym-objects.git")
	initBareMirrorFixture(t, symObjBare)
	if err := os.RemoveAll(filepath.Join(symObjBare, "objects")); err != nil {
		t.Fatalf("remove objects: %v", err)
	}
	if err := os.Symlink(filepath.Join(externalBare, "objects"), filepath.Join(symObjBare, "objects")); err != nil {
		t.Fatalf("symlink objects: %v", err)
	}
	if p, ok := ResolveSharedBareMirror([]string{sharedRoot}, "acme", "sym-objects"); ok {
		t.Fatalf("symlinked objects dir escaping root must be rejected, got %q", p)
	}

	// 5d. Symlinked HEAD file inside an otherwise local bare repo.
	symHeadBare := filepath.Join(sharedRoot, "acme", "sym-head.git")
	initBareMirrorFixture(t, symHeadBare)
	if err := os.Remove(filepath.Join(symHeadBare, "HEAD")); err != nil {
		t.Fatalf("remove HEAD: %v", err)
	}
	if err := os.Symlink(filepath.Join(externalBare, "HEAD"), filepath.Join(symHeadBare, "HEAD")); err != nil {
		t.Fatalf("symlink HEAD: %v", err)
	}
	if p, ok := ResolveSharedBareMirror([]string{sharedRoot}, "acme", "sym-head"); ok {
		t.Fatalf("symlinked HEAD file escaping root must be rejected, got %q", p)
	}

	// 5e. Symlinked config file inside an otherwise local bare repo.
	symCfgBare := filepath.Join(sharedRoot, "acme", "sym-cfg.git")
	initBareMirrorFixture(t, symCfgBare)
	if err := os.Remove(filepath.Join(symCfgBare, "config")); err != nil {
		t.Fatalf("remove config: %v", err)
	}
	if err := os.Symlink(filepath.Join(externalBare, "config"), filepath.Join(symCfgBare, "config")); err != nil {
		t.Fatalf("symlink config: %v", err)
	}
	if p, ok := ResolveSharedBareMirror([]string{sharedRoot}, "acme", "sym-cfg"); ok {
		t.Fatalf("symlinked config file escaping root must be rejected, got %q", p)
	}
}

func TestSharedBareMirrorGitCloneReferenceIfAbleAlternates(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcRepo, _ := initTestGitRepo(t)

	upstreamBare := filepath.Join(tmp, "upstream", "demo.git")
	if res, err := gitx.Run(ctx, gitx.Options{
		AllowLocalFileProtocol: true,
		StdoutLimit:            64 * 1024,
		StderrLimit:            64 * 1024,
	}, "clone", "--bare", srcRepo, upstreamBare); err != nil {
		t.Fatalf("create upstream bare: %v (%s)", err, res.Stderr)
	}

	sharedRoot := filepath.Join(tmp, "shared-mirrors")
	sharedMirror := filepath.Join(sharedRoot, "acme", "demo.git")
	if err := os.MkdirAll(filepath.Dir(sharedMirror), 0o750); err != nil {
		t.Fatalf("mkdir shared mirror parent: %v", err)
	}
	if res, err := gitx.Run(ctx, gitx.Options{
		AllowLocalFileProtocol: true,
		StdoutLimit:            64 * 1024,
		StderrLimit:            64 * 1024,
	}, "clone", "--bare", upstreamBare, sharedMirror); err != nil {
		t.Fatalf("create shared bare mirror: %v (%s)", err, res.Stderr)
	}

	refMirror, ok := ResolveSharedBareMirror([]string{sharedRoot}, "acme", "demo")
	if !ok {
		t.Fatal("expected ResolveSharedBareMirror to find acme/demo.git")
	}

	dstClone := filepath.Join(tmp, "cloned-ws")
	if res, err := gitx.Run(ctx, gitx.Options{
		AllowLocalFileProtocol: true,
		StdoutLimit:            64 * 1024,
		StderrLimit:            64 * 1024,
	}, "clone", "--depth", "50", "--reference-if-able", refMirror, upstreamBare, dstClone); err != nil {
		t.Fatalf("git clone --reference-if-able failed: %v (%s)", err, res.Stderr)
	}

	altBytes, err := os.ReadFile(filepath.Join(dstClone, ".git", "objects", "info", "alternates"))
	if err != nil {
		t.Fatalf("expected .git/objects/info/alternates to exist after --reference-if-able clone: %v", err)
	}
	wantObjDir := filepath.ToSlash(filepath.Join(refMirror, "objects"))
	if !strings.Contains(filepath.ToSlash(string(altBytes)), wantObjDir) {
		t.Fatalf("expected alternates to reference %q, got %q", wantObjDir, string(altBytes))
	}
}
