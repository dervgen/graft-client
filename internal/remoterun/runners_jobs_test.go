package remoterun

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testMockHostKey = "198.51.100.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

func writeTestTarGz(t *testing.T, path string, fn func(tw *tar.Writer)) []byte {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	fn(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func waitJobDone(t *testing.T, mgr *JobManager, jobID string) JobView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var final JobView
	var err error
	for time.Now().Before(deadline) {
		final, err = mgr.GetJob(jobID, 0, 65536)
		if err != nil {
			t.Fatal(err)
		}
		if final.Status != JobStatusRunning {
			return final
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for job %s (last=%+v)", jobID, final)
	return final
}

func TestDetectProjectCommandPriorityAndErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		kind      string
		files     map[string]string
		subdir    string
		wantArgv  []string
		wantError bool
	}{
		{
			name:     "justfile check preferred for test",
			kind:     "test",
			files:    map[string]string{"justfile": "test:\n\techo t\ncheck:\n\techo c\n", "go.mod": "module x\n"},
			wantArgv: []string{"just", "check"},
		},
		{
			name:     "justfile package preferred for build",
			kind:     "build",
			files:    map[string]string{"justfile": "build:\n\techo b\npackage:\n\techo p\n", "go.mod": "module x\n"},
			wantArgv: []string{"just", "package"},
		},
		{
			name:     "go module test",
			kind:     "test",
			files:    map[string]string{"go.mod": "module example.com/demo\n"},
			wantArgv: []string{"go", "test", "./..."},
		},
		{
			name:     "go module build",
			kind:     "build",
			files:    map[string]string{"go.mod": "module example.com/demo\n"},
			wantArgv: []string{"go", "build", "./..."},
		},
		{
			name:     "subdir detection resolves nested package",
			kind:     "test",
			subdir:   "apps/web",
			files:    map[string]string{"go.mod": "module root\n", "apps/web/package.json": `{"scripts":{"test":"vitest"}}`, "apps/web/pnpm-lock.yaml": ""},
			wantArgv: []string{"pnpm", "run", "test"},
		},
		{
			name:     "bazel workspace test",
			kind:     "test",
			files:    map[string]string{"MODULE.bazel": "module(name=\"demo\")\n"},
			wantArgv: []string{"bazel", "test", "//..."},
		},
		{
			name:     "python pytest",
			kind:     "test",
			files:    map[string]string{"pyproject.toml": "[tool.pytest.ini_options]\naddopts = \"-q\"\n"},
			wantArgv: []string{"pytest"},
		},
		{
			name:     "python uv build",
			kind:     "build",
			files:    map[string]string{"pyproject.toml": "[project]\nname = \"demo\"\n"},
			wantArgv: []string{"uv", "build"},
		},
		{
			name:     "pnpm test",
			kind:     "test",
			files:    map[string]string{"package.json": `{"scripts":{"test":"vitest"}}`, "pnpm-lock.yaml": ""},
			wantArgv: []string{"pnpm", "run", "test"},
		},
		{
			name:     "npm build",
			kind:     "build",
			files:    map[string]string{"package.json": `{"scripts":{"build":"vite build"}}`},
			wantArgv: []string{"npm", "run", "build"},
		},
		{
			name:     "cargo build",
			kind:     "build",
			files:    map[string]string{"Cargo.toml": "[package]\nname=\"demo\"\n"},
			wantArgv: []string{"cargo", "build", "--release"},
		},
		{
			name:     "makefile test",
			kind:     "test",
			files:    map[string]string{"Makefile": "test:\n\techo ok\n"},
			wantArgv: []string{"make", "test"},
		},
		{
			name:      "empty directory errors",
			kind:      "test",
			files:     map[string]string{},
			wantError: true,
		},
		{
			name:      "missing subdir errors",
			kind:      "test",
			subdir:    "apps/missing",
			files:     map[string]string{"go.mod": "module root\n"},
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for name, body := range tc.files {
				full := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var got []string
			var err error
			if tc.subdir != "" {
				got, _, err = DetectProjectCommandInSubdir(dir, tc.subdir, tc.kind)
			} else {
				got, _, err = DetectProjectCommand(dir, tc.kind)
			}
			if tc.wantError {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("expected ErrInvalidInput, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !slices.Equal(got, tc.wantArgv) {
				t.Fatalf("got %v, want %v", got, tc.wantArgv)
			}
		})
	}

	t.Run("rejects symlink subdir", func(t *testing.T) {
		t.Parallel()
		ws := t.TempDir()
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "go.mod"), []byte("module esc\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(ws, "linksub")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, _, err := DetectProjectCommandInSubdir(ws, "linksub", "test"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for symlink subdir, got %v", err)
		}
	})
}

func TestParseGPUSpecAndValidators(t *testing.T) {
	t.Parallel()

	good := []struct {
		in      string
		backend string
		tier    string
	}{
		{"", "", ""},
		{"colab", "colab", "T4"},
		{"colab:L4", "colab", "L4"},
		{"colab:T4 --high-mem", "colab", "T4 --high-mem"},
		{"A100", "colab", "A100"},
		{"ssh:ubuntu-gpu1", "ssh", "ubuntu-gpu1"},
	}
	for _, tc := range good {
		b, tier, err := ParseGPUSpec(tc.in)
		if err != nil || b != tc.backend || tier != tc.tier {
			t.Fatalf("ParseGPUSpec(%q) = (%q, %q, %v), want (%q, %q, nil)", tc.in, b, tier, err, tc.backend, tc.tier)
		}
	}
	for _, bad := range []string{"colab:V999", "ssh:../bad", "unknown-runner"} {
		if _, _, err := ParseGPUSpec(bad); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ParseGPUSpec(%q) expected ErrInvalidInput, got %v", bad, err)
		}
	}

	if _, err := ValidateArtifactPaths([]string{"dist/app.tar.gz", "bin/graft"}); err != nil {
		t.Fatalf("valid artifact paths failed: %v", err)
	}
	for _, bad := range [][]string{
		{"../escape"},
		{"/etc/passwd"},
		{".git/config"},
		{".env"},
		{".ssh/id_rsa"},
		{"credentials.json"},
		{"master.key"},
		{"dist;rm -rf /"},
	} {
		if _, err := ValidateArtifactPaths(bad); err == nil {
			t.Fatalf("expected artifact path %v to be rejected", bad)
		}
	}

	if _, err := ValidatePublishDir("/opt/releases/graft"); err != nil {
		t.Fatalf("valid publish dir failed: %v", err)
	}
	for _, bad := range []string{"", "/", "relative/path", "/opt/../etc", "/opt/a;b"} {
		if _, err := ValidatePublishDir(bad); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidatePublishDir(%q) expected ErrInvalidInput, got %v", bad, err)
		}
	}

	dep, err := ValidateDeploySpec(DeploySpec{Service: "graft", ExpectedCommit: "abc123"})
	if err != nil {
		t.Fatalf("ValidateDeploySpec failed: %v", err)
	}
	if dep.BinPath != "/usr/local/bin/graft" || dep.BaseURL != "http://127.0.0.1:8790" || dep.EnvFile != "/etc/graft/graft.env" {
		t.Fatalf("unexpected deploy defaults: %+v", dep)
	}
	if _, err := ValidateDeploySpec(DeploySpec{Service: "bad;svc"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected invalid service to fail, got %v", err)
	}
	if _, err := ValidateDeploySpec(DeploySpec{BaseURL: "ftp://evil.example"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected invalid base_url to fail, got %v", err)
	}
}

func TestInspectAndVerifyArtifactTarballSecurityAndSHA(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	goodTar := filepath.Join(dir, "good.tar.gz")
	writeTestTarGz(t, goodTar, func(tw *tar.Writer) {
		body := []byte("hello-artifact\n")
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "dist/app.bin", Size: int64(len(body)), Mode: 0o755})
		_, _ = tw.Write(body)
	})
	bundle, err := InspectAndVerifyArtifactTarball(goodTar)
	if err != nil {
		t.Fatalf("InspectAndVerifyArtifactTarball(good) failed: %v", err)
	}
	sum := sha256.Sum256([]byte("hello-artifact\n"))
	if len(bundle.Entries) != 1 || bundle.Entries[0].Name != "dist/app.bin" || bundle.Entries[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("unexpected bundle entries: %+v", bundle)
	}

	for _, tc := range []struct {
		name string
		hdr  *tar.Header
		body string
	}{
		{"symlink", &tar.Header{Typeflag: tar.TypeSymlink, Name: "dist/link", Linkname: "/etc/passwd"}, ""},
		{"traversal", &tar.Header{Typeflag: tar.TypeReg, Name: "../evil", Size: 1, Mode: 0o644}, "x"},
		{"nested_traversal", &tar.Header{Typeflag: tar.TypeReg, Name: "a/../../evil", Size: 1, Mode: 0o644}, "x"},
		{"git", &tar.Header{Typeflag: tar.TypeReg, Name: ".git/config", Size: 1, Mode: 0o644}, "x"},
		{"env", &tar.Header{Typeflag: tar.TypeReg, Name: ".env", Size: 1, Mode: 0o644}, "x"},
		{"ssh_dir", &tar.Header{Typeflag: tar.TypeReg, Name: ".ssh/authorized_keys", Size: 1, Mode: 0o644}, "x"},
		{"credentials_json", &tar.Header{Typeflag: tar.TypeReg, Name: "google-credentials.json", Size: 1, Mode: 0o644}, "x"},
		{"master_key", &tar.Header{Typeflag: tar.TypeReg, Name: "state/master.key", Size: 1, Mode: 0o644}, "x"},
	} {
		badTar := filepath.Join(dir, "bad-"+tc.name+".tar.gz")
		writeTestTarGz(t, badTar, func(tw *tar.Writer) {
			_ = tw.WriteHeader(tc.hdr)
			if len(tc.body) > 0 {
				_, _ = tw.Write([]byte(tc.body))
			}
		})
		if _, err := InspectAndVerifyArtifactTarball(badTar); err == nil {
			t.Fatalf("expected bad tarball %q to fail verification", tc.name)
		}
	}

	dupTar := filepath.Join(dir, "dup.tar.gz")
	writeTestTarGz(t, dupTar, func(tw *tar.Writer) {
		body := []byte("x")
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "dist/app", Size: 1, Mode: 0o755})
		_, _ = tw.Write(body)
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "./dist/app", Size: 1, Mode: 0o755})
		_, _ = tw.Write(body)
	})
	if _, err := InspectAndVerifyArtifactTarball(dupTar); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected duplicate tar member to fail with ErrInvalidInput, got %v", err)
	}

	emptyTar := filepath.Join(dir, "empty.tar.gz")
	writeTestTarGz(t, emptyTar, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "dist/", Mode: 0o755})
	})
	if _, err := InspectAndVerifyArtifactTarball(emptyTar); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected empty tarball to return ErrInvalidInput, got %v", err)
	}

	linkTar := filepath.Join(dir, "link.tar.gz")
	if err := os.Symlink(goodTar, linkTar); err == nil {
		if _, err := InspectAndVerifyArtifactTarball(linkTar); err == nil {
			t.Fatal("expected symlink tarball to be rejected by O_NOFOLLOW")
		}
	}
}

func TestBuildRemoteScriptsAndColabWrapperWithArtifacts(t *testing.T) {
	t.Parallel()

	packCmd, err := buildRemoteArtifactPackCommand("linux", "/tmp/graft-runs/ws1", []string{"dist/sub/app.tar.gz"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--exclude=.git", "--exclude=*[Ss][Ee][Cc][Rr][Ee][Tt]*", "--exclude=id_dsa", "--exclude=id_ecdsa", "--exclude=.ssh", "[ -L 'dist' ]", "[ -L 'dist/sub' ]", "[ -L 'dist/sub/app.tar.gz' ]"} {
		if !strings.Contains(packCmd, want) {
			t.Fatalf("pack command missing %q:\n%s", want, packCmd)
		}
	}
	if strings.Contains(packCmd, "--dereference=false") {
		t.Fatalf("unexpected GNU-invalid flag in pack command: %s", packCmd)
	}

	pubCmd, err := buildRemotePublishCommand("/opt/releases", "app.tar.gz", strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sha256sum", "/opt/releases/app.tar.gz.sha256", "EXIT INT TERM", "umask 022"} {
		if !strings.Contains(pubCmd, want) {
			t.Fatalf("publish command missing %q:\n%s", want, pubCmd)
		}
	}

	depCmd, err := buildRemoteDeployCommand(DeploySpec{
		Service:          "graft",
		BundleBinaryName: "graft",
		BinPath:          "/usr/local/bin/graft",
		EnvFile:          "/etc/graft/graft.env",
		BaseURL:          "http://127.0.0.1:8790",
		ExpectedCommit:   "a3f7983",
		TimeoutSeconds:   30,
	}, "graft.tar.gz", strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"umask 077", "rolling back", "MANIFEST.json", "SHA256SUMS", "ui_embedded", "systemctl restart", "/readyz", "connection-info", "${SUDO} test -f \"$ENV_FILE\"", "a3f7983"} {
		if !strings.Contains(depCmd, want) {
			t.Fatalf("deploy command missing %q:\n%s", want, depCmd)
		}
	}
	if strings.Contains(depCmd, "python3") {
		t.Fatalf("deploy command should not depend on python3:\n%s", depCmd)
	}

	wrapper, err := buildColabWrapperScriptWithArtifacts("run_1", true, "/tmp/src.tar.gz", true, "/tmp/art.tar.gz", "repo-a", ".", "venv312", []string{"pytest", "-q"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"def _is_sensitive_rel", "def _safe_extract", "data_filter", "max_files = 50000", "Unsafe primary_mount", "has_artifacts", "remote_artifacts_path", "primary_dir", "GRAFT_EXIT_CODE_"} {
		if !strings.Contains(wrapper, want) {
			t.Fatalf("colab wrapper missing %q:\n%s", want, wrapper)
		}
	}

	if bashPath, err := exec.LookPath("bash"); err == nil {
		for label, script := range map[string]string{
			"pack":    packCmd,
			"publish": pubCmd,
			"deploy":  depCmd,
		} {
			cmd := exec.CommandContext(context.Background(), bashPath, "-n")
			cmd.Stdin = strings.NewReader(script)
			if out, runErr := cmd.CombinedOutput(); runErr != nil {
				t.Fatalf("%s script failed bash -n: %v\noutput: %s\nscript:\n%s", label, runErr, string(out), script)
			}
		}
	}
	if pyPath, err := exec.LookPath("python3"); err == nil {
		pyFile := filepath.Join(t.TempDir(), "wrapper.py")
		if wErr := os.WriteFile(pyFile, []byte(wrapper), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		cmd := exec.CommandContext(context.Background(), pyPath, "-m", "py_compile", pyFile)
		if out, runErr := cmd.CombinedOutput(); runErr != nil {
			t.Fatalf("colab wrapper failed py_compile: %v\noutput: %s\nscript:\n%s", runErr, string(out), wrapper)
		}
	}
}

type fakeGPURunner struct {
	mu           sync.Mutex
	acquireCalls int
	releaseCalls int
	releaseErr   error
	blockWait    bool
	lastReq      GPURunRequest
	exitCode     int
	output       string
}

func (f *fakeGPURunner) Backend() string { return "fakegpu" }

func (f *fakeGPURunner) Acquire(_ context.Context, req GPURunRequest) (GPUResource, error) {
	f.mu.Lock()
	f.acquireCalls++
	f.lastReq = req
	f.mu.Unlock()
	return GPUResource{
		Backend:     "fakegpu",
		LeaseID:     "cl_0123456789abcdef",
		SessionName: "fake-sess",
		Accelerator: req.Accelerator,
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	}, nil
}

func (f *fakeGPURunner) PrepareExec(ctx context.Context, _ GPUResource, _ GPURunRequest) (*exec.Cmd, func(), error) {
	if f.blockWait {
		if runtime.GOOS == "windows" {
			return exec.CommandContext(ctx, "pwsh", "-NoProfile", "-Command", "Start-Sleep -Seconds 30"), func() {}, nil
		}
		return exec.CommandContext(ctx, "sleep", "30"), func() {}, nil
	}
	if f.exitCode != 0 {
		return exec.CommandContext(ctx, "sh", "-c", "printf '%s\\n' \"$1\"; exit 2", "fake", f.output, ".graft-colab-exec-run_deadbeef0001-0.py"), func() {}, nil
	}
	return exec.CommandContext(ctx, "sh", "-c", "printf '%s\\n' \"$1\"; exit 0", "fake", f.output, ".graft-colab-exec-run_deadbeef0001-0.py"), func() {}, nil
}

func (f *fakeGPURunner) Release(_ context.Context, _ GPUResource) error {
	f.mu.Lock()
	f.releaseCalls++
	err := f.releaseErr
	f.mu.Unlock()
	return err
}

func TestJobManagerColabLifecycleValidationAndPruning(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "go.mod"), []byte("module demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(StoreConfig{
		DataDir:   dir,
		MasterKey: testMasterKeyHex(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "mac-box",
		Name:          "macOS host",
		Host:          "198.51.100.8",
		User:          "dev",
		OS:            "darwin",
		HostKey:       "198.51.100.8 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY-DARWIN\n-----END OPENSSH PRIVATE KEY-----\n",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "unpinned-linux",
		Name:          "Unpinned Linux",
		Host:          "198.51.100.9",
		User:          "root",
		OS:            "linux",
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY-UNPIN\n-----END OPENSSH PRIVATE KEY-----\n",
	}); err != nil {
		t.Fatal(err)
	}

	mgr := NewJobManager(store, func(wsID string, _ []string) ([]SyncSource, bool, string, string, string, error) {
		return []SyncSource{{WorkspaceID: wsID, MountName: "demo", Root: wsDir}}, false, "", wsID, wsDir, nil
	}, nil)
	defer mgr.Close()

	// Synchronous early validation checks.
	if _, err := mgr.StartJob(JobRequest{Kind: JobKindTest, WorkspaceID: "ws_demo", GPU: "colab:A100", Argv: []string{"nvidia-smi"}}); !errors.Is(err, ErrConfirmRequired) {
		t.Fatalf("expected ErrConfirmRequired for A100 without confirm, got %v", err)
	}
	if _, err := mgr.StartJob(JobRequest{Kind: JobKindTest, WorkspaceID: "ws_demo", GPU: "colab:T4", PythonEnv: "bogus", Argv: []string{"pytest"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid python_env, got %v", err)
	}
	if _, err := mgr.StartJob(JobRequest{Kind: JobKindBuild, WorkspaceID: "ws_demo", TargetID: "unpinned-linux", Argv: []string{"go", "build", "./..."}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for unpinned SSH target, got %v", err)
	}
	if _, err := mgr.StartJob(JobRequest{Kind: JobKindBuild, WorkspaceID: "ws_demo", TargetID: "mac-box", Deploy: &DeploySpec{Service: "graft"}, Argv: []string{"go", "build", "./..."}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for darwin systemd deploy, got %v", err)
	}
	if _, err := mgr.StartJob(JobRequest{Kind: JobKindBuild, WorkspaceID: "ws_demo", TargetID: "mac-box", Publish: &PublishSpec{TargetID: "unpinned-linux", DestDir: "/opt/releases"}, Argv: []string{"go", "build", "./..."}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for unpinned publish target, got %v", err)
	}

	// Custom pluggable GPU runner + strict job ID regex.
	fg := &fakeGPURunner{output: "gpu-ok"}
	mgr.RegisterGPURunner(fg)
	if _, err := mgr.GetJob("job_../evil", 0, 1024); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad job id, got %v", err)
	}
	if err := mgr.DeleteJob("job_bad"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad delete id, got %v", err)
	}

	// Happy path + KeepLease=true.
	keepColab := &fakeGPURunner{output: "CUDA OK\nGRAFT_EXIT_CODE_run_deadbeef0001=0"}
	mgr.gpuRunners["colab"] = keepColab
	kJob, err := mgr.StartJob(JobRequest{Kind: JobKindTest, WorkspaceID: "ws_demo", GPU: "colab:L4", KeepLease: true, Argv: []string{"nvidia-smi"}})
	if err != nil {
		t.Fatal(err)
	}
	final := waitJobDone(t, mgr, kJob.ID)
	if final.Status != JobStatusCompleted || !final.LeaseKept || keepColab.releaseCalls != 0 {
		t.Fatalf("expected KeepLease=true to retain lease, got final=%+v rel=%d", final, keepColab.releaseCalls)
	}

	// CancelJob forces lease release even when KeepLease=true.
	cancelColab := &fakeGPURunner{blockWait: true}
	mgr.gpuRunners["colab"] = cancelColab
	cJob, err := mgr.StartJob(JobRequest{Kind: JobKindTest, WorkspaceID: "ws_demo", GPU: "colab:T4", KeepLease: true, Argv: []string{"pytest"}})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		v, _ := mgr.GetJob(cJob.ID, 0, 1024)
		if v.LeaseID != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := mgr.CancelJob(cJob.ID); err != nil {
		t.Fatal(err)
	}
	final = waitJobDone(t, mgr, cJob.ID)
	if final.Status != JobStatusCanceled || final.LeaseKept || cancelColab.releaseCalls != 1 {
		t.Fatalf("expected cancel to release lease even with KeepLease, got final=%+v rel=%d", final, cancelColab.releaseCalls)
	}

	// Sentinel failure + Release error surfaced in JobView.Error.
	failColab := &fakeGPURunner{output: "assertion failed\nGRAFT_EXIT_CODE_run_deadbeef0001=1", releaseErr: errors.New("colab stop timeout")}
	mgr.gpuRunners["colab"] = failColab
	fJob, err := mgr.StartJob(JobRequest{Kind: JobKindTest, WorkspaceID: "ws_demo", GPU: "colab:T4", Argv: []string{"pytest"}})
	if err != nil {
		t.Fatal(err)
	}
	final = waitJobDone(t, mgr, fJob.ID)
	if final.Status != JobStatusFailed || final.ExitCode != 1 || !strings.Contains(final.Error, "lease release failed") {
		t.Fatalf("expected failed exit=1 + release error, got %+v", final)
	}

	// Command exit 0 + Release error must NOT report JobStatusCompleted.
	relFailColab := &fakeGPURunner{output: "CUDA OK\nGRAFT_EXIT_CODE_run_deadbeef0001=0", releaseErr: errors.New("colab stop 503")}
	mgr.gpuRunners["colab"] = relFailColab
	rfJob, err := mgr.StartJob(JobRequest{Kind: JobKindTest, WorkspaceID: "ws_demo", GPU: "colab:T4", Argv: []string{"pytest"}})
	if err != nil {
		t.Fatal(err)
	}
	final = waitJobDone(t, mgr, rfJob.ID)
	if final.Status != JobStatusFailed || !strings.Contains(final.Error, "lease release failed") {
		t.Fatalf("expected failed status on release error even when exit=0, got %+v", final)
	}

	// PruneExpired removes expired finished jobs while keeping active ones, and cap eviction skips running jobs.
	mgr.mu.Lock()
	runEntry := &managedJob{view: JobView{ID: "job_0000000000aa", Status: JobStatusRunning}, logBuf: newJobLogBuffer(1024), logOut: newRedactingLogWriter(newJobLogBuffer(1024), nil)}
	mgr.jobs[runEntry.view.ID] = runEntry
	mgr.jobOrder = append([]string{runEntry.view.ID}, mgr.jobOrder...)
	for i := 0; i < maxRetainedRunnerJobs+2; i++ {
		id := fmt.Sprintf("job_%012x", i+1)
		lb := newJobLogBuffer(1024)
		mgr.jobs[id] = &managedJob{view: JobView{ID: id, Status: JobStatusCompleted, FinishedAt: time.Now().UTC()}, logBuf: lb, logOut: newRedactingLogWriter(lb, nil)}
		mgr.jobOrder = append(mgr.jobOrder, id)
	}
	mgr.mu.Unlock()

	mgr.PruneExpired(time.Now().UTC().Add(time.Minute))
	mgr.mu.Lock()
	_, runStillThere := mgr.jobs[runEntry.view.ID]
	orderLen := len(mgr.jobOrder)
	mgr.mu.Unlock()
	if !runStillThere || orderLen != maxRetainedRunnerJobs {
		t.Fatalf("expected running job kept and total pruned to %d, got runStillThere=%v orderLen=%d", maxRetainedRunnerJobs, runStillThere, orderLen)
	}

	// OpenArtifact rejects path escape outside job dir.
	badArtID := "job_abcdef012345"
	mgr.mu.Lock()
	mgr.jobs[badArtID] = &managedJob{
		view:            JobView{ID: badArtID, Status: JobStatusCompleted, ArtifactReady: true},
		artifactTarPath: filepath.Join(dir, "outside.tar.gz"),
		logBuf:          newJobLogBuffer(1024),
	}
	mgr.mu.Unlock()
	if _, _, err := mgr.OpenArtifact(badArtID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for artifact outside job dir, got %v", err)
	}
}

func TestRedactingLogWriterSplitsAcrossChunks(t *testing.T) {
	t.Parallel()
	buf := newJobLogBuffer(4096)
	secret := "SUPER_SECRET_TOKEN_987654"
	w := newRedactingLogWriter(buf, []string{secret})
	_, _ = w.Write([]byte("prefix SUPER_SEC"))
	_, _ = w.Write([]byte("RET_TOKEN_987654 suffix"))
	w.Flush()
	got := buf.tailString(4096)
	if strings.Contains(got, secret) || !strings.Contains(got, "prefix *** suffix") {
		t.Fatalf("expected split secret redacted, got %q", got)
	}
}

func TestJobManagerEndToEndSSHBuildAndPrebuildColab(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "go.mod"), []byte("module demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sampleTarPath := filepath.Join(dir, "sample.tar.gz")
	writeTestTarGz(t, sampleTarPath, func(tw *tar.Writer) {
		body := []byte("binary-content")
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "bin/graft", Size: int64(len(body)), Mode: 0o755})
		_, _ = tw.Write(body)
	})

	// Executable mock ssh script exercising real os/exec + redactingLogWriter streaming.
	if runtime.GOOS == "windows" {
		t.Skip("mock-ssh helper uses a POSIX #!/bin/sh script")
	}
	mockSSH := filepath.Join(dir, "mock-ssh")
	mockScript := `#!/bin/sh
cmd=""
for a in "$@"; do cmd="$a"; done
case "$cmd" in
  *"-czf -"*)
    cat "` + sampleTarPath + `"
    ;;
  *"graft-publish"*)
    cat >/dev/null
    echo "[graft-publish] published ok"
    ;;
  *"systemctl restart"*)
    cat >/dev/null
    echo "[graft-deploy] deploy OK: graft (/usr/local/bin/graft)"
    ;;
  *)
    cat >/dev/null || true
    echo "MOCK_SSH_OK MY_SSH_PASSPHRASE_XYZ"
    ;;
esac
`
	if err := os.WriteFile(mockSSH, []byte(mockScript), 0o755); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(StoreConfig{
		DataDir:   dir,
		MasterKey: testMasterKeyHex(),
		SSHBinary: mockSSH,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "build-host-1",
		Name:          "Ubuntu Dev 1",
		Host:          "198.51.100.7",
		User:          "root",
		OS:            "linux",
		IsDefault:     true,
		HostKey:       testMockHostKey,
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY\n-----END OPENSSH PRIVATE KEY-----\n",
		Passphrase:    "MY_SSH_PASSPHRASE_XYZ",
	}); err != nil {
		t.Fatal(err)
	}

	mgr := NewJobManager(store, func(wsID string, _ []string) ([]SyncSource, bool, string, string, string, error) {
		return []SyncSource{{WorkspaceID: wsID, MountName: "demo", Root: wsDir}}, false, "", wsID, wsDir, nil
	}, nil)
	defer mgr.Close()

	// Default target resolved canonically, tests-first + artifact collect + publish + deploy.
	job, err := mgr.StartJob(JobRequest{
		Kind:          JobKindBuild,
		WorkspaceID:   "ws_build_e2e",
		RunTestsFirst: true,
		Artifacts:     []string{"bin/graft"},
		Publish:       &PublishSpec{DestDir: "/opt/releases/graft"},
		Deploy:        &DeploySpec{Service: "graft", ExpectedCommit: "a3f7983"},
	})
	if err != nil {
		t.Fatalf("StartJob(build) failed: %v", err)
	}
	if job.TargetID != "build-host-1" {
		t.Fatalf("expected canonical default target_id build-host-1, got %q", job.TargetID)
	}
	final := waitJobDone(t, mgr, job.ID)
	if final.Status != JobStatusCompleted || !final.ArtifactReady || final.PublishedTo == "" || final.DeployedTo == "" {
		t.Fatalf("unexpected build job final state: %+v", final)
	}
	if strings.Contains(final.Output, "MY_SSH_PASSPHRASE_XYZ") {
		t.Fatalf("expected SSH passphrase redacted from job output, got %q", final.Output)
	}

	// OpenArtifact works and stays inside jobDir.
	f, view, err := mgr.OpenArtifact(job.ID)
	if err != nil {
		t.Fatalf("OpenArtifact failed: %v", err)
	}
	_ = f.Close()
	if view.ArtifactTarSHA256 == "" || view.ArtifactTarSize <= 0 {
		t.Fatalf("unexpected artifact metadata: %+v", view)
	}

	// Colab Prebuild: builds on default SSH host and passes staged artifact tar to GPURunner.
	fakeColab := &fakeGPURunner{output: "GPU PREBUILT OK\nGRAFT_EXIT_CODE_run_deadbeef0001=0"}
	mgr.gpuRunners["colab"] = fakeColab
	pJob, err := mgr.StartJob(JobRequest{
		Kind:        JobKindTest,
		WorkspaceID: "ws_gpu_prebuild",
		GPU:         "colab:T4",
		Prebuild:    true,
		Artifacts:   []string{"bin/graft"},
		Argv:        []string{"nvidia-smi"},
	})
	if err != nil {
		t.Fatalf("StartJob(colab prebuild) failed: %v", err)
	}
	if pJob.TargetID != "build-host-1" {
		t.Fatalf("expected canonical prebuild target_id build-host-1, got %q", pJob.TargetID)
	}
	pFinal := waitJobDone(t, mgr, pJob.ID)
	if pFinal.Status != JobStatusCompleted || fakeColab.lastReq.ArtifactTarPath == "" || fakeColab.releaseCalls != 1 {
		t.Fatalf("unexpected prebuild colab result: final=%+v artPath=%q rel=%d", pFinal, fakeColab.lastReq.ArtifactTarPath, fakeColab.releaseCalls)
	}
}

func TestFetchPublishAndDeployArtifactsWithMockSSH(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	sampleTarPath := filepath.Join(dir, "sample.tar.gz")
	sampleTarBytes := writeTestTarGz(t, sampleTarPath, func(tw *tar.Writer) {
		body := []byte("binary-content")
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "bin/graft", Size: int64(len(body)), Mode: 0o755})
		_, _ = tw.Write(body)
	})

	var calls []string
	var lastStdinLen int
	store, err := NewStore(StoreConfig{
		DataDir:   dir,
		MasterKey: testMasterKeyHex(),
		SSHBinary: "/usr/bin/ssh",
		CommandRunner: func(_ context.Context, _ []string, stdin []byte, _ string, args ...string) ([]byte, []byte, int, error) {
			cmd := args[len(args)-1]
			calls = append(calls, cmd)
			lastStdinLen = len(stdin)
			if strings.Contains(cmd, "tar") && strings.Contains(cmd, "-czf -") {
				return sampleTarBytes, nil, 0, nil
			}
			return []byte("ok\n"), nil, 0, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "build-host-1",
		Name:          "Ubuntu Dev 1",
		Host:          "198.51.100.7",
		User:          "root",
		HostKey:       testMockHostKey,
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY\n-----END OPENSSH PRIVATE KEY-----\n",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "mac-dev1",
		Name:          "macOS Dev 1",
		Host:          "198.51.100.8",
		User:          "dev",
		OS:            "darwin",
		HostKey:       "198.51.100.8 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY\n-----END OPENSSH PRIVATE KEY-----\n",
	}); err != nil {
		t.Fatal(err)
	}

	dstTar := filepath.Join(dir, "fetched.tar.gz")
	bundle, err := store.FetchRemoteArtifacts(context.Background(), "build-host-1", "ws_build1", "", []string{"bin/graft"}, dstTar)
	if err != nil {
		t.Fatalf("FetchRemoteArtifacts failed: %v", err)
	}
	if len(bundle.Entries) != 1 || bundle.Entries[0].Name != "bin/graft" || bundle.SHA256 == "" {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}

	if err := store.PublishArtifactBundle(context.Background(), PublishSpec{
		TargetID: "build-host-1",
		DestDir:  "/opt/releases/graft",
	}, bundle, "graft-test.tar.gz"); err != nil {
		t.Fatalf("PublishArtifactBundle failed: %v", err)
	}
	if lastStdinLen != len(sampleTarBytes) {
		t.Fatalf("expected publish stdin=%d bytes, got %d", len(sampleTarBytes), lastStdinLen)
	}

	if _, err := store.DeployArtifactBundle(context.Background(), DeploySpec{
		TargetID: "mac-dev1",
		Service:  "graft",
	}, bundle, "graft-test.tar.gz"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected darwin DeployArtifactBundle to fail with ErrInvalidInput, got %v", err)
	}

	dryOut, err := store.DeployArtifactBundle(context.Background(), DeploySpec{
		TargetID: "build-host-1",
		Service:  "graft",
		DryRun:   true,
	}, bundle, "graft-test.tar.gz")
	if err != nil || !strings.Contains(dryOut, "[deploy dry-run]") {
		t.Fatalf("DeployArtifactBundle dry-run unexpected: err=%v out=%q", err, dryOut)
	}
	prevCalls := len(calls)
	if _, err := store.DeployArtifactBundle(context.Background(), DeploySpec{
		TargetID:       "build-host-1",
		Service:        "graft",
		ExpectedCommit: "a3f7983",
	}, bundle, "graft-test.tar.gz"); err != nil {
		t.Fatalf("DeployArtifactBundle failed: %v", err)
	}
	if len(calls) != prevCalls+1 || !strings.Contains(calls[len(calls)-1], "systemctl restart") {
		t.Fatalf("expected deploy SSH call with systemctl restart, got calls=%v", calls)
	}
}
