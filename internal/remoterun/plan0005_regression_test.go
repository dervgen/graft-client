package remoterun

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestValidateRemoteCommandArgv_RejectsArbitraryExtensions(t *testing.T) {
	t.Parallel()

	for _, allowed := range [][]string{
		{"go", "test", "./..."},
		{"python.exe", "-m", "pytest"},
		{"bazel", "test", "//..."},
	} {
		if err := ValidateRemoteCommandArgv(allowed, nil); err != nil {
			t.Fatalf("expected %v allowed, got %v", allowed, err)
		}
	}
	for _, forbidden := range [][]string{
		{"go.sh"},
		{"python.evil"},
		{"node.py"},
		{"make.bat"},
		{"clang.sh"},
	} {
		if err := ValidateRemoteCommandArgv(forbidden, nil); !errors.Is(err, ErrForbidden) {
			t.Fatalf("expected %v rejected with ErrForbidden, got %v", forbidden, err)
		}
	}
}

func TestPrepareSSHInvocation_PassphraseBatchModeAndEnvSanitization(t *testing.T) {
	t.Setenv("GRAFT_ADMIN_TOKEN", "super-secret-admin")
	t.Setenv("GRAFT_KEY_ENCRYPTION_KEY", "super-secret-master-key")

	store, err := NewStore(StoreConfig{
		DataDir:   t.TempDir(),
		MasterKey: testMasterKeyHex(),
		SSHBinary: "/usr/bin/ssh",
	})
	if err != nil {
		t.Fatal(err)
	}

	recWithPass := sshTargetRecord{
		Summary:       SSHTargetSummary{ID: "t1", Host: "198.51.100.4", Port: 22, User: "root"},
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nDUMMY\n-----END OPENSSH PRIVATE KEY-----\n",
		Passphrase:    "my-passphrase",
		HostKey:       "198.51.100.4 ssh-ed25519 AAAA",
	}
	args, env, cleanup, err := store.prepareSSHInvocation(recWithPass, false, "", "")
	if err != nil {
		t.Fatalf("prepareSSHInvocation(passphrase): %v", err)
	}
	defer cleanup()
	if !slices.Contains(args, "BatchMode=no") {
		t.Fatalf("expected BatchMode=no when passphrase is set, got %v", args)
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "GRAFT_") {
			t.Fatalf("GRAFT_* server env leaked into ssh subprocess: %q", kv)
		}
	}

	// Unpinned target must fail closed on SyncWorkspaceToSSH and PrepareSSHExecCmd.
	tgt, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "unpinned",
		Name:          "Unpinned",
		Host:          "198.51.100.5",
		User:          "root",
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nDUMMY\n-----END OPENSSH PRIVATE KEY-----\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.PrepareSSHExecCmd(context.Background(), tgt.ID, "ws_1", ".", "", []string{"go", "version"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for unpinned SSH target, got %v", err)
	}
}

func TestUpdateSSHTarget_EndpointChangeInvalidatesHostKey(t *testing.T) {
	t.Parallel()

	const validHostKey = "198.51.100.4 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	store, err := NewStore(StoreConfig{
		DataDir:   t.TempDir(),
		MasterKey: testMasterKeyHex(),
		SSHBinary: "/usr/bin/ssh",
	})
	if err != nil {
		t.Fatal(err)
	}

	tgt, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "pinned-host",
		Name:          "Pinned Host",
		Host:          "198.51.100.4",
		Port:          22,
		User:          "root",
		HostKey:       validHostKey,
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nDUMMY\n-----END OPENSSH PRIVATE KEY-----\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !tgt.HasHostKey || tgt.HostKeyFingerprint == "" {
		t.Fatalf("expected pinned host key after add, got %+v", tgt)
	}

	// Changing Host without supplying a new HostKey must invalidate the old host key and require re-verification.
	newHost := "198.51.100.9"
	updated, err := store.UpdateSSHTarget(context.Background(), tgt.ID, UpdateSSHTargetInput{
		Host: &newHost,
	})
	if err != nil {
		t.Fatalf("UpdateSSHTarget(Host): %v", err)
	}
	if updated.HasHostKey || updated.HostKeyFingerprint != "" || updated.Status != StatusUnverified {
		t.Fatalf("expected Host change to clear HostKey and reset status to unverified, got %+v", updated)
	}
	if _, _, err := store.PrepareSSHExecCmd(context.Background(), tgt.ID, "ws_1", ".", "", []string{"go", "version"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected unverified host after IP change to fail closed with ErrForbidden, got %v", err)
	}

	// Re-pin key, then change Port without supplying a new HostKey -> must also invalidate.
	hk := validHostKey
	if _, err := store.UpdateSSHTarget(context.Background(), tgt.ID, UpdateSSHTargetInput{HostKey: &hk}); err != nil {
		t.Fatalf("re-pin HostKey: %v", err)
	}
	newPort := 2222
	updatedPort, err := store.UpdateSSHTarget(context.Background(), tgt.ID, UpdateSSHTargetInput{
		Port: &newPort,
	})
	if err != nil {
		t.Fatalf("UpdateSSHTarget(Port): %v", err)
	}
	if updatedPort.HasHostKey || updatedPort.HostKeyFingerprint != "" || updatedPort.Status != StatusUnverified {
		t.Fatalf("expected Port change to clear HostKey and reset status to unverified, got %+v", updatedPort)
	}
}

func TestVerifySSHTarget_MissingHostKeyFailsClosed(t *testing.T) {
	t.Parallel()

	store, err := NewStore(StoreConfig{
		DataDir:   t.TempDir(),
		MasterKey: testMasterKeyHex(),
		SSHBinary: "/usr/bin/ssh",
		CommandRunner: func(_ context.Context, _ []string, _ []byte, _ string, _ ...string) ([]byte, []byte, int, error) {
			// Simulate SSH exiting 0 without writing anything to UserKnownHostsFile.
			return []byte("__GRAFT_SSH_OK__\nLinux x86_64\n8\n"), nil, 0, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	tgt, err := store.AddSSHTarget(context.Background(), AddSSHTargetInput{
		ID:            "no-kh-target",
		Name:          "No KH Target",
		Host:          "198.51.100.10",
		User:          "root",
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nDUMMY\n-----END OPENSSH PRIVATE KEY-----\n",
	})
	if err != nil {
		t.Fatal(err)
	}

	res, vErr := store.VerifySSHTarget(context.Background(), tgt.ID)
	if vErr == nil {
		t.Fatalf("expected VerifySSHTarget to fail closed when no host key was captured, got res=%+v", res)
	}
	if res.Target.Status != StatusError || res.Target.HasHostKey || !strings.Contains(res.Target.LastError, "no valid host key") {
		t.Fatalf("expected StatusError and missing host key reason, got %+v", res.Target)
	}
}
