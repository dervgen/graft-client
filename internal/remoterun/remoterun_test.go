package remoterun

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func testMasterKeyHex() string {
	return strings.Repeat("ab", 32)
}

func TestVaultPersistenceRedactsAndRejectsMetadataIP(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var secrets []string
	var secMu sync.Mutex

	store, err := NewStore(StoreConfig{
		DataDir:          dir,
		MasterKey:        testMasterKeyHex(),
		AllowLoopbackSSH: false,
		OnSecret: func(s string) {
			secMu.Lock()
			secrets = append(secrets, s)
			secMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	// Metadata IP must be blocked fail-closed.
	if _, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		Name:          "bad-meta",
		Host:          "169.254.169.254",
		User:          "root",
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTSECRETKEY\n-----END OPENSSH PRIVATE KEY-----\n",
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for metadata IP, got %v", err)
	}

	// Headscale CGNAT IP + valid target should persist encrypted and redact secrets.
	tgt, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "build-host-2",
		Name:          "Ubuntu Dev 2",
		Host:          "198.51.100.4",
		User:          "root",
		WorkRoot:      "/root/work/workspaces/graft",
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPERPRIVATEKEYDATA\n-----END OPENSSH PRIVATE KEY-----\n",
		Passphrase:    "passphrase-123",
	})
	if err != nil {
		t.Fatalf("AddSSHTarget failed: %v", err)
	}
	if !tgt.HasPrivateKey || !tgt.HasPassphrase || tgt.MaskedKeyHint == "" {
		t.Fatalf("unexpected SSH summary flags: %+v", tgt)
	}

	acc, err := store.AddColabAccount(AddColabAccountInput{
		Alias:           "paid-1",
		CredentialsJSON: `{"type":"authorized_user","client_id":"cid","client_secret":"csec-secret","refresh_token":"1//0e-refresh-token-xyz"}`,
	})
	if err != nil {
		t.Fatalf("AddColabAccount failed: %v", err)
	}
	if acc.Alias != "paid-1" || !strings.Contains(acc.MaskedHint, "****") {
		t.Fatalf("unexpected Colab summary: %+v", acc)
	}

	// Confirm raw vault file on disk does not contain plaintext secrets.
	vaultBytes, err := os.ReadFile(filepath.Join(dir, "state", "remote-runners.enc"))
	if err != nil {
		t.Fatalf("read vault: %v", err)
	}
	if strings.Contains(string(vaultBytes), "SUPERPRIVATEKEYDATA") || strings.Contains(string(vaultBytes), "1//0e-refresh-token-xyz") {
		t.Fatal("encrypted vault must not contain plaintext secrets")
	}

	// Reload with same key and verify OnSecret receives secrets again.
	var reloadedSecrets []string
	reloaded, err := NewStore(StoreConfig{
		DataDir:   dir,
		MasterKey: testMasterKeyHex(),
		OnSecret: func(s string) {
			reloadedSecrets = append(reloadedSecrets, s)
		},
	})
	if err != nil {
		t.Fatalf("reload store failed: %v", err)
	}
	list, _ := reloaded.ListSSHTargets()
	if len(list) != 1 || list[0].ID != "build-host-2" {
		t.Fatalf("unexpected reloaded targets: %+v", list)
	}
	if !slices.Contains(reloadedSecrets, "1//0e-refresh-token-xyz") || !slices.Contains(reloadedSecrets, "passphrase-123") {
		t.Fatalf("expected all secret components registered in OnSecret, got %+v", reloadedSecrets)
	}

	// Wrong master key must fail to load.
	if _, err := NewStore(StoreConfig{
		DataDir:   dir,
		MasterKey: strings.Repeat("cd", 32),
	}); err == nil {
		t.Fatal("expected error loading encrypted vault with wrong key")
	}
}

func TestBuildWorkspaceArchiveExcludesGitSecretsAndSymlinks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wsMain := filepath.Join(dir, "fulgur")
	wsDep := filepath.Join(dir, "aether")
	for _, p := range []string{
		filepath.Join(wsMain, ".git"),
		filepath.Join(wsMain, "src"),
		filepath.Join(wsDep, "include"),
	} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outsideFile := filepath.Join(dir, "outside.txt")
	_ = os.WriteFile(outsideFile, []byte("HOST_SECRET"), 0o600)
	_ = os.WriteFile(filepath.Join(wsMain, ".git", "config"), []byte("git-secret"), 0o600)
	_ = os.WriteFile(filepath.Join(wsMain, ".env"), []byte("DB_PASS=1"), 0o600)
	_ = os.WriteFile(filepath.Join(wsMain, "src", "main.cc"), []byte("int main() { return 0; }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDep, "include", "aether.h"), []byte("#pragma once\n"), 0o644)
	_ = os.Symlink(outsideFile, filepath.Join(wsMain, "leak_link"))

	archivePath := filepath.Join(dir, "bundle.tar.gz")
	manifest, err := BuildWorkspaceArchive(context.Background(), archivePath, []SyncSource{
		{WorkspaceID: "ws_1", MountName: "fulgur", Root: wsMain},
		{WorkspaceID: "base_aether", MountName: "aether", Root: wsDep},
	}, true)
	if err != nil {
		t.Fatalf("BuildWorkspaceArchive failed: %v", err)
	}
	if manifest.Files != 2 {
		t.Fatalf("manifest.Files = %d, want 2 (main.cc + aether.h)", manifest.Files)
	}

	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	var names []string
	for {
		hdr, rErr := tr.Next()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			t.Fatal(rErr)
		}
		names = append(names, hdr.Name)
	}
	joined := strings.Join(names, ",")
	if !strings.Contains(joined, "fulgur/src/main.cc") || !strings.Contains(joined, "aether/include/aether.h") {
		t.Fatalf("expected multi-repo paths in tar, got %v", names)
	}
	for _, forbidden := range []string{".git", ".env", "leak_link"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("tar unexpectedly included forbidden entry %q in %v", forbidden, names)
		}
	}
}

func TestSSHVerifySyncAndCommandBuilding(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wsDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "go.mod"), []byte("module example.com/test\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var calls [][]string
	store, err := NewStore(StoreConfig{
		DataDir:          dir,
		MasterKey:        testMasterKeyHex(),
		SSHBinary:        "/usr/bin/ssh",
		AllowLoopbackSSH: true,
		CommandRunner: func(_ context.Context, _ []string, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
			calls = append(calls, append([]string{name}, args...))
			for idx, a := range args {
				if a == "UserKnownHostsFile" || strings.HasPrefix(a, "UserKnownHostsFile=") {
					khPath := strings.TrimPrefix(a, "UserKnownHostsFile=")
					if idx+1 < len(args) && khPath == "" {
						khPath = args[idx+1]
					}
					if strings.Contains(args[len(args)-1], "__GRAFT_SSH_OK__") {
						_ = os.WriteFile(khPath, []byte("198.51.100.4 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"), 0o600)
					}
				}
			}
			if len(stdin) > 0 {
				return []byte("synced"), nil, 0, nil
			}
			return []byte("__GRAFT_SSH_OK__\nLinux x86_64\n16\n"), nil, 0, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	tgt, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "build-host-2",
		Name:          "Dev2",
		Host:          "198.51.100.4",
		User:          "root",
		WorkRoot:      "/root/work/workspaces/graft",
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY\n-----END OPENSSH PRIVATE KEY-----\n",
	})
	if err != nil {
		t.Fatal(err)
	}

	verifyRes, err := store.VerifySSHTarget(context.Background(), tgt.ID)
	if err != nil {
		t.Fatalf("VerifySSHTarget failed: %v", err)
	}
	if !verifyRes.PinnedHostKey || !verifyRes.Target.HasHostKey || !strings.Contains(verifyRes.HostInfo, "Linux x86_64") {
		t.Fatalf("unexpected verify result: %+v", verifyRes)
	}

	// Disallowed shell must be refused.
	if _, err := store.ValidateSSHExec(tgt.ID, []string{"bash", "-c", "id"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for shell invocation, got %v", err)
	}

	remoteDir, manifest, err := store.SyncWorkspaceToSSH(context.Background(), tgt.ID, "ws_1234", []SyncSource{
		{WorkspaceID: "ws_1234", MountName: "repo", Root: wsDir},
	}, false)
	if err != nil {
		t.Fatalf("SyncWorkspaceToSSH failed: %v", err)
	}
	if remoteDir != "/root/work/workspaces/graft/ws_1234" || manifest.Files != 1 {
		t.Fatalf("unexpected sync output dir=%q manifest=%+v", remoteDir, manifest)
	}

	cmd, cleanup, err := store.PrepareSSHExecCmd(context.Background(), tgt.ID, "ws_1234", "sub;evil", "", []string{"go", "test", "./..."})
	if err != nil {
		t.Fatalf("PrepareSSHExecCmd failed: %v", err)
	}
	cleanup()
	if !strings.Contains(strings.Join(cmd.Args, " "), "'/root/work/workspaces/graft/ws_1234/sub;evil'") {
		t.Fatalf("expected POSIX-quoted subdir in ssh args, got %v", cmd.Args)
	}
	if _, _, badErr := store.PrepareSSHExecCmd(context.Background(), tgt.ID, "ws_1234", "../escape", "", []string{"go", "test"}); !errors.Is(badErr, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for ../escape subdir, got %v", badErr)
	}

	execCmd, cleanup, err := store.PrepareSSHExecCmd(context.Background(), tgt.ID, "ws_1234", ".", "", []string{"go", "test", "./..."})
	if err != nil {
		t.Fatalf("PrepareSSHExecCmd failed: %v", err)
	}
	defer cleanup()
	joined := strings.Join(execCmd.Args, " ")
	if !strings.Contains(joined, "StrictHostKeyChecking=yes") || !strings.Contains(joined, "cd '/root/work/workspaces/graft/ws_1234' && exec 'go' 'test' './...'") {
		t.Fatalf("unexpected ssh args: %v", execCmd.Args)
	}
}

func TestColabLifecycleFailoverSentinelAndReaper(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)

	var stoppedSessions []string
	var newCalls int
	store, err := NewStore(StoreConfig{
		DataDir:             dir,
		MasterKey:           testMasterKeyHex(),
		ColabBinary:         "/usr/local/bin/colab",
		MaxColabTTL:         4 * time.Hour,
		DefaultColabIdleTTL: 15 * time.Minute,
		Now:                 func() time.Time { return now },
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, args ...string) ([]byte, []byte, int, error) {
			sub := ""
			for i := 0; i < len(args); i++ {
				if args[i] == "--config" {
					i++
					continue
				}
				if strings.HasPrefix(args[i], "--auth=") {
					continue
				}
				sub = args[i]
				break
			}
			switch sub {
			case "sessions":
				return []byte("[colab] No active sessions found on server.\n"), nil, 0, nil
			case "usage":
				return []byte("Available compute units: 42.50\n"), nil, 0, nil
			case "new":
				newCalls++
				// Fail first attempt with 412 quota error on first account, succeed on second.
				if newCalls == 1 {
					return nil, []byte("HTTP 412 TooManyAssignmentsError"), 1, errors.New("exit 1")
				}
				return []byte("Created session"), nil, 0, nil
			case "stop":
				for i := 0; i < len(args)-1; i++ {
					if args[i] == "-s" {
						stoppedSessions = append(stoppedSessions, args[i+1])
					}
				}
				return []byte("Stopped"), nil, 0, nil
			case "upload":
				return []byte("Uploaded"), nil, 0, nil
			default:
				return nil, nil, 0, nil
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	acc1, err := store.AddColabAccount(AddColabAccountInput{
		Alias:           "acct-1",
		Priority:        10,
		CredentialsJSON: `{"type":"authorized_user","refresh_token":"tok1-secret"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddColabAccount(AddColabAccountInput{
		Alias:           "acct-2",
		Priority:        20,
		AllowedGPUs:     []string{"CPU", "T4", "A100"},
		CredentialsJSON: `{"type":"authorized_user","refresh_token":"tok2-secret"}`,
	}); err != nil {
		t.Fatal(err)
	}

	vRes, err := store.VerifyColabAccount(context.Background(), acc1.ID)
	if err != nil {
		t.Fatalf("VerifyColabAccount failed: %v", err)
	}
	if vRes.CUBalance == nil || *vRes.CUBalance != 42.5 {
		t.Fatalf("expected CU balance 42.5, got %+v", vRes)
	}

	// Expensive GPU without confirm=true must fail closed.
	if _, err := store.ApplyColabLease(context.Background(), ApplyColabInput{
		Accelerator: "A100",
	}); !errors.Is(err, ErrConfirmRequired) {
		t.Fatalf("expected ErrConfirmRequired for A100 without confirm, got %v", err)
	}

	// Standard T4 fails over from acct-1 (412) to acct-2!
	lease, err := store.ApplyColabLease(context.Background(), ApplyColabInput{
		Accelerator: "T4",
		Purpose:     "gpu unit tests",
		TTL:         "30m",
		IdleTTL:     "10m",
	})
	if err != nil {
		t.Fatalf("ApplyColabLease failover failed: %v", err)
	}
	if lease.AccountAlias != "acct-2" || lease.Accelerator != "T4" || lease.Status != LeaseActive {
		t.Fatalf("unexpected lease: %+v", lease)
	}

	// Prepare exec and verify sentinel parser.
	wsDir := filepath.Join(dir, "ws")
	_ = os.MkdirAll(wsDir, 0o755)
	_ = os.WriteFile(filepath.Join(wsDir, "test_ok.py"), []byte("def test_pass(): assert True\n"), 0o644)
	cmd, cleanup, err := store.SyncAndPrepareColabExec(context.Background(), lease.ID, []SyncSource{
		{WorkspaceID: "ws_1", MountName: "repo", Root: wsDir},
	}, false, ".", "auto", []string{"pytest", "-q"}, 2*time.Minute)
	if err != nil {
		t.Fatalf("SyncAndPrepareColabExec failed: %v", err)
	}
	defer cleanup()
	if !slices.Contains(cmd.Args, "exec") || !slices.Contains(cmd.Args, lease.SessionName) {
		t.Fatalf("unexpected colab exec args: %v", cmd.Args)
	}

	if code, ok := ParseColabExitSentinel("line 1\nGRAFT_EXIT_CODE=0\n"); !ok || code != 0 {
		t.Fatalf("expected sentinel 0, got code=%d ok=%v", code, ok)
	}
	if _, ok := ParseColabExitSentinel("truncated without marker"); ok {
		t.Fatal("expected missing sentinel to return ok=false")
	}

	// Finish the prepared exec before testing idle-TTL reaping (in-flight execs suppress idle reaping).
	cleanup()

	// Advance clock past idle TTL (10m) and confirm reaper stops the forgotten Colab VM!
	now = now.Add(11 * time.Minute)
	reaped := store.ReapExpiredLeases(context.Background())
	if reaped != 1 {
		t.Fatalf("expected ReapExpiredLeases=1, got %d", reaped)
	}
	if !slices.Contains(stoppedSessions, lease.SessionName) {
		t.Fatalf("expected reaper to stop %s, stopped=%v", lease.SessionName, stoppedSessions)
	}
	listAfter := store.ListColab()
	if len(listAfter.Leases) != 1 || listAfter.Leases[0].Status != LeaseReleased {
		t.Fatalf("expected lease released, got %+v", listAfter.Leases)
	}
}

func TestColabReleaseBillingSafetyRetryAndSecretRedaction(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	keepActive := true
	fakeColab := filepath.Join(dir, "colab")
	_ = os.WriteFile(fakeColab, []byte("#!/bin/sh\n"), 0o755)
	cred := `{"type":"authorized_user","client_id":"cid","client_secret":"SUPER_CSEC","refresh_token":"1//SUPER_REFRESH","access_token":"ya29.SUPER_ACCESS"}`

	store, err := NewStore(StoreConfig{
		DataDir:     dir,
		MasterKey:   testMasterKeyHex(),
		ColabBinary: fakeColab,
		Now:         func() time.Time { return now },
		CommandRunner: func(ctx context.Context, env []string, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, " sessions"):
				if keepActive {
					return []byte("[graft-acct-1-aaaaaa] (T4)\n"), nil, 0, nil
				}
				return []byte("No active sessions\n"), nil, 0, nil
			case strings.Contains(joined, " stop "):
				// Simulate misleading exit 0 while echoing raw single-field secret tokens.
				return nil, []byte("err token=1//SUPER_REFRESH csec=SUPER_CSEC acc=ya29.SUPER_ACCESS"), 0, nil
			case strings.Contains(joined, " usage"):
				return []byte("Current balance: 50.0 CU\n"), nil, 0, nil
			case strings.Contains(joined, " new "):
				return []byte("created"), nil, 0, nil
			default:
				return nil, nil, 0, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Bounds enforced on AddColabAccount.
	if _, err := store.AddColabAccount(AddColabAccountInput{Alias: "bad-gpu", CredentialsJSON: cred, MaxSameGPU: 9}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected MaxSameGPU > 8 rejected, got %v", err)
	}
	if _, err := store.AddColabAccount(AddColabAccountInput{Alias: "bad-tot", CredentialsJSON: cred, MaxTotalSessions: 17}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected MaxTotalSessions > 16 rejected, got %v", err)
	}

	acc, err := store.AddColabAccount(AddColabAccountInput{Alias: "acct-1", CredentialsJSON: cred, AllowedGPUs: []string{"T4"}})
	if err != nil {
		t.Fatalf("AddColabAccount: %v", err)
	}

	// Seed an active lease whose session name matches the stubbed still-active session.
	lease := ColabLease{
		ID:           "cl_abcdef1234567890",
		AccountID:    acc.ID,
		AccountAlias: acc.Alias,
		SessionName:  "graft-acct-1-aaaaaa",
		Accelerator:  "T4",
		Status:       LeaseActive,
		TTLSeconds:   3600,
		CreatedAt:    now,
		LastActiveAt: now,
		ExpiresAt:    now.Add(time.Hour),
	}
	store.mu.Lock()
	store.colabLeases[lease.ID] = lease
	store.mu.Unlock()

	// Release must NOT mark LeaseReleased when sessions still lists the VM even though stop returned 0!
	res, relErr := store.ReleaseColabLease(context.Background(), lease.ID)
	if relErr == nil || res.Lease.Status != LeaseError || res.VerifiedStopped {
		t.Fatalf("expected ReleaseColabLease to keep LeaseError when still active, got res=%+v err=%v", res, relErr)
	}

	// Account deletion must fail while a LeaseError lease still references it.
	if delErr := store.DeleteColabAccount(acc.ID); !errors.Is(delErr, ErrBusy) {
		t.Fatalf("expected ErrBusy deleting account with LeaseError lease, got %v", delErr)
	}

	// Individual token redaction on VerifyColabAccount errors.
	store.mu.Lock()
	origRunner := store.runner
	store.runner = func(ctx context.Context, env []string, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
		return nil, []byte("bad refresh=1//SUPER_REFRESH secret=SUPER_CSEC access=ya29.SUPER_ACCESS"), 1, nil
	}
	store.mu.Unlock()
	vRes, _ := store.VerifyColabAccount(context.Background(), acc.ID)
	for _, secret := range []string{"1//SUPER_REFRESH", "SUPER_CSEC", "ya29.SUPER_ACCESS"} {
		if strings.Contains(vRes.Account.LastError, secret) {
			t.Fatalf("unredacted secret %q leaked into LastError: %q", secret, vRes.Account.LastError)
		}
	}
	store.mu.Lock()
	store.runner = origRunner
	store.mu.Unlock()

	// ReapExpiredLeases retries LeaseError only after backoff elapses.
	keepActive = false
	if got := store.ReapExpiredLeases(context.Background()); got != 0 {
		t.Fatalf("expected backoff to defer immediate LeaseError retry, reaped=%d", got)
	}
	now = now.Add(31 * time.Second)
	if got := store.ReapExpiredLeases(context.Background()); got != 1 {
		t.Fatalf("expected ReapExpiredLeases to retry and release LeaseError after backoff, reaped=%d", got)
	}

	// DeleteColabAccount now succeeds and cleans up state/colab/<alias>.
	accStateDir := filepath.Join(dir, "state", "colab", acc.Alias)
	_ = os.MkdirAll(accStateDir, 0o700)
	if err := store.DeleteColabAccount(acc.ID); err != nil {
		t.Fatalf("DeleteColabAccount after release: %v", err)
	}
	if _, statErr := os.Stat(accStateDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected state/colab/%s removed on account delete, statErr=%v", acc.Alias, statErr)
	}

	// Credential rotation resets verification state.
	acc2, err := store.AddColabAccount(AddColabAccountInput{Alias: "acct-2", CredentialsJSON: cred})
	if err != nil {
		t.Fatalf("AddColabAccount acct-2: %v", err)
	}
	store.mu.Lock()
	r2 := store.colabAccounts[acc2.ID]
	r2.Summary.Status = StatusVerified
	r2.Summary.LastError = "old-err"
	store.colabAccounts[acc2.ID] = r2
	store.mu.Unlock()
	newCred := `{"type":"authorized_user","refresh_token":"1//NEW_TOKEN_9999"}`
	updated, err := store.UpdateColabAccount(acc2.ID, UpdateColabAccountInput{CredentialsJSON: &newCred})
	if err != nil {
		t.Fatalf("UpdateColabAccount: %v", err)
	}
	if updated.Status != StatusUnverified || updated.LastError != "" {
		t.Fatalf("expected credential rotation to reset status/error, got %+v", updated)
	}
}

func TestSSHSanitizeVariantsSubdirAndEndpointChangeRace(t *testing.T) {
	t.Parallel()
	pem := "-----BEGIN OPENSSH PRIVATE KEY-----\nLINE1\nLINE2\n-----END OPENSSH PRIVATE KEY-----\n"
	noTrail := strings.TrimSuffix(pem, "\n")
	escaped := strings.ReplaceAll(noTrail, "\n", `\n`)
	for _, sample := range []string{pem, noTrail, escaped} {
		got := sanitizeSecrets("boom: "+sample, pem)
		if strings.Contains(got, "LINE1") || strings.Contains(got, "LINE2") {
			t.Fatalf("sanitizeSecrets leaked PEM variant: %q", got)
		}
	}

	if _, err := resolveRemoteSubdir("windows", `C:\graft-runs\ws`, "", `C:\Windows\System32`); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected Windows drive-letter subdir rejected, got %v", err)
	}

	dir := t.TempDir()
	var store *Store
	var err error
	changed := false
	fakeSSH := filepath.Join(dir, "ssh")
	_ = os.WriteFile(fakeSSH, []byte("#!/bin/sh\n"), 0o755)
	store, err = NewStore(StoreConfig{
		DataDir:          dir,
		MasterKey:        testMasterKeyHex(),
		SSHBinary:        fakeSSH,
		AllowLoopbackSSH: true,
		CommandRunner: func(ctx context.Context, env []string, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
			if !changed {
				changed = true
				newHost := "198.51.100.99"
				_, _ = store.UpdateSSHTarget(ctx, "ssh_race", UpdateSSHTargetInput{Host: &newHost})
			}
			return []byte("__GRAFT_SSH_OK__\nLinux x86_64\n8\n"), nil, 0, nil
		},
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if _, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "ssh_race",
		Name:          "Race",
		Host:          "198.51.100.10",
		User:          "root",
		HostKey:       "198.51.100.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		PrivateKeyPEM: pem,
	}); err != nil {
		t.Fatalf("AddSSHTarget: %v", err)
	}
	if _, err := store.VerifySSHTarget(context.Background(), "ssh_race"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy when endpoint changes during VerifySSHTarget, got %v", err)
	}
}

func TestNegativeOrZeroColabIdleTTLFallsBackToDefault(t *testing.T) {
	t.Parallel()
	for _, rawIdle := range []time.Duration{0, -1, -time.Second} {
		store, err := NewStore(StoreConfig{
			DataDir:             t.TempDir(),
			MasterKey:           testMasterKeyHex(),
			DefaultColabIdleTTL: rawIdle,
		})
		if err != nil {
			t.Fatalf("NewStore(idleTTL=%v): %v", rawIdle, err)
		}
		if store.defaultColabIdleTTL != DefaultColabIdleTTL {
			t.Fatalf("idleTTL=%v: expected fallback %v, got %v", rawIdle, DefaultColabIdleTTL, store.defaultColabIdleTTL)
		}
	}
}

func TestWindowsSubdirAndWorkRootValidation(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{`sub\..\..\etc`, `..\escape`, `a\b\..\..\..\c`} {
		if _, err := resolveRemoteSubdir("windows", `C:\graft-runs\ws`, "", bad); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected Windows backslash traversal %q rejected, got %v", bad, err)
		}
	}
	if _, err := resolveRemoteSubdir("windows", `C:\graft-runs\ws`, `..\evil`, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected unsafe multiRepoPrimary rejected, got %v", err)
	}
	for _, badRoot := range []string{`C:foo`, `1:\graft`, `C:\`, `C:\a\..\b`} {
		if _, err := normalizeWorkRoot(badRoot, "windows"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected invalid windows work_root %q rejected, got %v", badRoot, err)
		}
	}
	if got, err := normalizeWorkRoot(`C:\graft-runs\`, "windows"); err != nil || got != `C:\graft-runs` {
		t.Fatalf("expected valid windows work_root normalized, got %q err=%v", got, err)
	}
}

func TestColabSessionsMixedUnparsedFailsClosedAndPurposeSanitized(t *testing.T) {
	t.Parallel()
	mixed := "graft-abc123 [T4] active\nSome unexpected new CLI footer format\n"
	if _, reliable := parseColabSessionsVerified(mixed); reliable {
		t.Fatal("mixed valid + unparsed session lines must not be treated as reliable")
	}
	if got := sanitizeLeasePurpose("hello\n\r\t" + strings.Repeat("x", 400)); len(got) != 256 || strings.ContainsAny(got, "\n\r\t") {
		t.Fatalf("sanitizeLeasePurpose failed bounds/control stripping: len=%d", len(got))
	}
}
