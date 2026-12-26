package remoterun

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"
)

func TestSSHHostValidation_DNSFailClosedAndRebindingPinned(t *testing.T) {
	t.Parallel()

	var (
		mu         sync.Mutex
		dnsIPs     []net.IPAddr
		dnsErr     error
		verifyArgs []string
	)

	store, err := NewStore(StoreConfig{
		DataDir:   t.TempDir(),
		MasterKey: testMasterKeyHex(),
		SSHBinary: "/usr/bin/ssh",
		LookupIP: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			mu.Lock()
			defer mu.Unlock()
			if dnsErr != nil {
				return nil, dnsErr
			}
			return slices.Clone(dnsIPs), nil
		},
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, []byte, int, error) {
			mu.Lock()
			verifyArgs = slices.Clone(args)
			mu.Unlock()
			for idx, a := range args {
				if a == "UserKnownHostsFile" || strings.HasPrefix(a, "UserKnownHostsFile=") {
					khPath := strings.TrimPrefix(a, "UserKnownHostsFile=")
					if khPath == "" && idx+1 < len(args) {
						khPath = args[idx+1]
					}
					if khPath != "" {
						_ = os.WriteFile(khPath, []byte("dev2.example.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"), 0o600)
					}
				}
			}
			return []byte("__GRAFT_SSH_OK__\nLinux x86_64\n16\n"), nil, 0, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	const keyPEM = "-----BEGIN OPENSSH PRIVATE KEY-----\nDUMMY\n-----END OPENSSH PRIVATE KEY-----\n"

	// 1. DNS error must fail closed (never fail open).
	mu.Lock()
	dnsErr = errors.New("nxdomain")
	mu.Unlock()
	if _, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "dns-fail",
		Name:          "DNS Fail",
		Host:          "dev2.example.internal",
		User:          "root",
		PrivateKeyPEM: keyPEM,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden on DNS failure, got %v", err)
	}

	// 2. Any resolved metadata IP must be rejected even when paired with a valid IP.
	mu.Lock()
	dnsErr = nil
	dnsIPs = []net.IPAddr{{IP: net.ParseIP("100.64.10.4")}, {IP: net.ParseIP("169.254.169.254")}}
	mu.Unlock()
	if _, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "dns-meta",
		Name:          "DNS Meta",
		Host:          "dev2.example.internal",
		User:          "root",
		PrivateKeyPEM: keyPEM,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when any resolved IP is metadata, got %v", err)
	}

	// 3. Valid DNS registers and verifies with pinned HostName + HostKeyAlias.
	mu.Lock()
	dnsIPs = []net.IPAddr{{IP: net.ParseIP("100.64.10.4")}}
	mu.Unlock()
	tgt, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "dns-ok",
		Name:          "DNS OK",
		Host:          "dev2.example.internal",
		User:          "root",
		PrivateKeyPEM: keyPEM,
	})
	if err != nil {
		t.Fatalf("AddSSHTarget valid DNS: %v", err)
	}
	if _, err := store.VerifySSHTarget(context.Background(), tgt.ID); err != nil {
		t.Fatalf("VerifySSHTarget valid DNS: %v", err)
	}
	mu.Lock()
	vJoined := strings.Join(verifyArgs, " ")
	mu.Unlock()
	if !strings.Contains(vJoined, "HostName=100.64.10.4") || !strings.Contains(vJoined, "HostKeyAlias=dev2.example.internal") {
		t.Fatalf("expected HostName + HostKeyAlias pinning during verify, got %s", vJoined)
	}

	// 4. DNS rebinding to metadata IP at connect time must be blocked before SSH exec/sync.
	mu.Lock()
	dnsIPs = []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}
	mu.Unlock()
	if _, _, err := store.PrepareSSHExecCmd(context.Background(), tgt.ID, "ws_1", ".", "", []string{"go", "version"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected DNS rebinding blocked on PrepareSSHExecCmd, got %v", err)
	}
	wsDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(wsDir, "a.go"), []byte("package a\n"), 0o644)
	if _, _, err := store.SyncWorkspaceToSSH(context.Background(), tgt.ID, "ws_1", []SyncSource{{WorkspaceID: "ws_1", MountName: "a", Root: wsDir}}, false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected DNS rebinding blocked on SyncWorkspaceToSSH, got %v", err)
	}

	// 5. Re-resolved valid IP pins OpenSSH HostName to the freshly validated IP.
	mu.Lock()
	dnsIPs = []net.IPAddr{{IP: net.ParseIP("100.64.10.8")}}
	mu.Unlock()
	cmd, cleanup, err := store.PrepareSSHExecCmd(context.Background(), tgt.ID, "ws_1", ".", "", []string{"go", "version"})
	if err != nil {
		t.Fatalf("PrepareSSHExecCmd after valid re-resolve: %v", err)
	}
	defer cleanup()
	cmdJoined := strings.Join(cmd.Args, " ")
	if !strings.Contains(cmdJoined, "HostName=100.64.10.8") || !strings.Contains(cmdJoined, "HostKeyAlias=dev2.example.internal") {
		t.Fatalf("expected fresh HostName=100.64.10.8 and HostKeyAlias=dev2.example.internal, got %s", cmdJoined)
	}
}

func makeInMemoryTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(content)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBuildRemoteSyncCommand_AtomicCleanSwapAndRollback(t *testing.T) {
	t.Parallel()

	// Unsafe path outside workRoot must be rejected.
	if _, err := buildRemoteSyncCommand("linux", "/tmp/work", "/"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for root target, got %v", err)
	}
	if _, err := buildRemoteSyncCommand("linux", "/tmp/work", "/tmp/other/ws"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for path outside workRoot, got %v", err)
	}

	// Windows encoded PowerShell script should decode cleanly with stage-and-swap logic.
	winCmd, err := buildRemoteSyncCommand("windows", `C:\graft-runs`, `C:\graft-runs\ws_1`)
	if err != nil {
		t.Fatalf("buildRemoteSyncCommand windows: %v", err)
	}
	parts := strings.Fields(winCmd)
	rawU16, err := base64.StdEncoding.DecodeString(parts[len(parts)-1])
	if err != nil {
		t.Fatalf("decode pwsh script: %v", err)
	}
	u16 := make([]uint16, len(rawU16)/2)
	for i := range u16 {
		u16[i] = uint16(rawU16[2*i]) | uint16(rawU16[2*i+1])<<8
	}
	decodedPS := string(utf16.Decode(u16))
	if !strings.Contains(decodedPS, ".graft-stage-") || !strings.Contains(decodedPS, "Move-Item") {
		t.Fatalf("unexpected decoded windows sync script: %s", decodedPS)
	}

	// Execute generated POSIX sync command against a real temp directory on POSIX hosts.
	if runtime.GOOS == "windows" {
		posixCmd, err := buildRemoteSyncCommand("linux", "/tmp/graft-runs", "/tmp/graft-runs/ws_1")
		if err != nil {
			t.Fatalf("buildRemoteSyncCommand linux: %v", err)
		}
		if !strings.Contains(posixCmd, ".graft-stage.") || !strings.Contains(posixCmd, "had_old") {
			t.Fatalf("unexpected linux sync script: %s", posixCmd)
		}
		return
	}
	workRoot := filepath.Join(t.TempDir(), "runs")
	remoteDir := filepath.Join(workRoot, "ws_1")
	posixCmd, err := buildRemoteSyncCommand("linux", workRoot, remoteDir)
	if err != nil {
		t.Fatalf("buildRemoteSyncCommand linux: %v", err)
	}

	runSync := func(stdin []byte) error {
		cmd := exec.Command("/bin/sh", "-c", posixCmd)
		cmd.Stdin = bytes.NewReader(stdin)
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			t.Logf("sync output: %s", string(out))
		}
		return runErr
	}

	// Sync 1: creates keep.txt and stale.txt.
	if err := runSync(makeInMemoryTarGz(t, map[string]string{
		"keep.txt":  "v1",
		"stale.txt": "remove-me",
	})); err != nil {
		t.Fatalf("first sync failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(remoteDir, "stale.txt")); err != nil {
		t.Fatalf("expected stale.txt after first sync: %v", err)
	}

	// Sync 2: corrupt tar stream must fail AND preserve existing remoteDir without leftover staging dirs.
	if err := runSync([]byte("not-a-valid-gzip-archive")); err == nil {
		t.Fatal("expected corrupt tar sync to fail")
	}
	if _, err := os.Stat(filepath.Join(remoteDir, "stale.txt")); err != nil {
		t.Fatalf("failed sync should preserve previous remoteDir: %v", err)
	}
	entries, _ := os.ReadDir(workRoot)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".graft-stage.") {
			t.Fatalf("failed sync leaked staging directory %q", e.Name())
		}
	}

	// Sync 3: clean sync without stale.txt removes the deleted file cleanly.
	if err := runSync(makeInMemoryTarGz(t, map[string]string{
		"keep.txt": "v2",
	})); err != nil {
		t.Fatalf("third sync failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(remoteDir, "stale.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected stale.txt removed after clean sync, err=%v", err)
	}
	got, err := os.ReadFile(filepath.Join(remoteDir, "keep.txt"))
	if err != nil || string(got) != "v2" {
		t.Fatalf("expected keep.txt=v2, got %q err=%v", string(got), err)
	}
}
