package keyring

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testHexMasterKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestStoreFailClosedNonLoopbackWithoutMasterKey(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(Config{
		StatePath:        filepath.Join(dir, "state", "github-keys.enc"),
		AllowAutoKeyFile: false,
	})
	if err != nil {
		t.Fatalf("NewStore unexpected error: %v", err)
	}
	if got := store.KeySource(); got != KeySourceUnconfigured {
		t.Fatalf("KeySource() = %q, want %q", got, KeySourceUnconfigured)
	}
	items, src := store.List()
	if len(items) != 0 || src != KeySourceUnconfigured {
		t.Fatalf("List() = (%d, %q), want (0, unconfigured)", len(items), src)
	}

	_, err = store.Add(AddInput{
		Name:  "prod-pat",
		Kind:  KindPAT,
		Token: "github_pat_1234567890abcdef",
	})
	if !errors.Is(err, ErrMasterKeyRequired) {
		t.Fatalf("Add error = %v, want ErrMasterKeyRequired", err)
	}
}

func TestStoreEncryptPersistReloadAndMasking(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state", "github-keys.enc")
	masterKey := testHexMasterKey(t)

	store, err := NewStore(Config{
		StatePath: statePath,
		MasterKey: masterKey,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if store.KeySource() != KeySourceEnv {
		t.Fatalf("KeySource = %q, want %q", store.KeySource(), KeySourceEnv)
	}

	secretTok := "github_pat_" + "11ABCXYZ9876543210secret"
	created, err := store.Add(AddInput{
		Name:          "graft-bot",
		Kind:          KindPAT,
		Token:         secretTok,
		RepoAllowlist: []string{"dervgen/*"},
		IsDefault:     true,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if created.MaskedHint != "github_pat_****cret" {
		t.Fatalf("MaskedHint = %q", created.MaskedHint)
	}
	summaryJSON, err := json.Marshal(created)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(summaryJSON), secretTok) {
		t.Fatalf("KeySummary leaked plaintext token in JSON: %s", summaryJSON)
	}

	diskRaw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read encrypted file: %v", err)
	}
	if strings.Contains(string(diskRaw), secretTok) {
		t.Fatalf("encrypted disk file leaked plaintext token")
	}

	// Reload with same master key
	reloaded, err := NewStore(Config{
		StatePath: statePath,
		MasterKey: masterKey,
	})
	if err != nil {
		t.Fatalf("reload Store: %v", err)
	}
	items, _ := reloaded.List()
	if len(items) != 1 || items[0].ID != created.ID {
		t.Fatalf("reloaded List = %+v", items)
	}

	// Wrong master key must fail closed
	if _, err := NewStore(Config{
		StatePath: statePath,
		MasterKey: testHexMasterKey(t),
	}); err == nil {
		t.Fatal("expected decryption failure with wrong master key")
	}

	// Allowlist enforcement
	resolved, err := reloaded.ResolveTokenForRepo("", "https://github.com/dervgen/graft-client")
	if err != nil {
		t.Fatalf("ResolveTokenForRepo allowed repo: %v", err)
	}
	if resolved.Token != secretTok {
		t.Fatalf("resolved token mismatch")
	}
	if _, err := reloaded.ResolveTokenForRepo("", "https://github.com/other-org/graft"); !errors.Is(err, ErrRepoNotAllowed) {
		t.Fatalf("expected ErrRepoNotAllowed for default key, got %v", err)
	}
	if _, err := reloaded.ResolveTokenForRepo(created.ID, "https://github.com/other-org/graft"); !errors.Is(err, ErrRepoNotAllowed) {
		t.Fatalf("expected ErrRepoNotAllowed for explicit key, got %v", err)
	}
}

func TestStoreAutoLocalMasterKeyAndVerify(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state", "github-keys.enc")
	secretTok := "ghp_ABCDEF1234567890"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secretTok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
			return
		}
		switch r.URL.Path {
		case "/user":
			w.Header().Set("X-OAuth-Scopes", "repo, read:org")
			_, _ = w.Write([]byte(`{"login":"graft-bot"}`))
		case "/repos/dervgen/graft-client":
			_, _ = w.Write([]byte(`{"full_name":"dervgen/graft-client","private":true,"permissions":{"pull":true,"push":true,"admin":false}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store, err := NewStore(Config{
		StatePath:        statePath,
		AllowAutoKeyFile: true,
		APIBaseURLFunc: func(string) string {
			return srv.URL
		},
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if store.KeySource() != KeySourceLocalFile {
		t.Fatalf("KeySource = %q, want %q", store.KeySource(), KeySourceLocalFile)
	}

	created, err := store.Add(AddInput{
		Name:  "local-dev",
		Kind:  KindPAT,
		Token: secretTok,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	res, err := store.Verify(context.Background(), created.ID, "https://github.com/dervgen/graft-client")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Key.Status != StatusVerified || res.Key.GitHubLogin != "graft-bot" {
		t.Fatalf("unexpected verify key state: %+v", res.Key)
	}
	if res.RepoAccess == nil || !res.RepoAccess.Push || !res.RepoAccess.Pull {
		t.Fatalf("unexpected repo access: %+v", res.RepoAccess)
	}
	if len(res.Key.Scopes) != 2 || res.Key.Scopes[0] != "repo" {
		t.Fatalf("unexpected scopes: %+v", res.Key.Scopes)
	}

	if err := store.Delete(created.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	items, _ := store.List()
	if len(items) != 0 {
		t.Fatalf("expected 0 items after delete, got %d", len(items))
	}
}

func TestParseRepoURLValidation(t *testing.T) {
	if host, owner, repo, err := ParseRepoURL("https://github.com/dervgen/graft-client.git"); err != nil || host != "github.com" || owner != "dervgen" || repo != "graft-client" {
		t.Fatalf("unexpected ParseRepoURL result: (%q, %q, %q, %v)", host, owner, repo, err)
	}
	for _, bad := range []string{
		"http://github.com/org/repo",
		"https://token@github.com/org/repo",
		"https://github.com:8443/org/repo",
		"https://github.com/org/repo?foo=bar",
		"https://github.com/../etc",
		"git@github.com:org/repo.git",
	} {
		if _, _, _, err := ParseRepoURL(bad); err == nil {
			t.Fatalf("expected ParseRepoURL(%q) to fail", bad)
		}
	}
}

func TestKeyringRejectsInvalidNonceLengthWithoutPanic(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state", "github-keys.enc")
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	badEnvelope := `{"version":1,"kdf":"hkdf-sha256","salt":"AAAA","nonce":"AA==","ciphertext":"AAAA"}`
	if err := os.WriteFile(statePath, []byte(badEnvelope), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(Config{
		StatePath: statePath,
		MasterKey: testHexMasterKey(t),
	}); err == nil || !strings.Contains(err.Error(), "nonce length") {
		t.Fatalf("expected nonce length error without panic, got %v", err)
	}
}

func TestKeyringEmptyStateFailsClosedAndDualKeyRotates(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state", "github-keys.enc")
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	oldKey := strings.Repeat("11", 32)
	newKey := strings.Repeat("22", 32)
	if _, err := NewStore(Config{StatePath: statePath, MasterKey: oldKey}); err == nil || !strings.Contains(err.Error(), "empty or truncated") {
		t.Fatalf("expected 0-byte keyring state to fail closed, got %v", err)
	}

	_ = os.Remove(statePath)
	s1, err := NewStore(Config{StatePath: statePath, MasterKey: oldKey})
	if err != nil {
		t.Fatalf("NewStore oldKey: %v", err)
	}
	added, err := s1.Add(AddInput{Name: "rot", Kind: KindPAT, Token: "ghp_" + "ROTATE12345678901234567890"})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	s1.Close()

	// Rotate using PrevMasterKey: decrypts with oldKey and auto-re-encrypts with newKey.
	s2, err := NewStore(Config{StatePath: statePath, MasterKey: newKey, PrevMasterKey: oldKey})
	if err != nil {
		t.Fatalf("NewStore rotate: %v", err)
	}
	if got, _ := s2.List(); len(got) != 1 || got[0].ID != added.ID {
		t.Fatalf("unexpected rotated keys: %+v", got)
	}
	s2.Close()

	// Subsequent reload works strictly with newKey alone (oldKey no longer needed).
	s3, err := NewStore(Config{StatePath: statePath, MasterKey: newKey})
	if err != nil {
		t.Fatalf("NewStore newKey only after rotation: %v", err)
	}
	if got, _ := s3.List(); len(got) != 1 || got[0].ID != added.ID {
		t.Fatalf("unexpected keys after newKey-only reload: %+v", got)
	}
	s3.Close()
}
