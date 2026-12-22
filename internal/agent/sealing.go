package agent

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/atomicfile"
	"github.com/dervgen/graft-common/envelope"
)

const sealingKeyFileName = "sealing.key"

// LoadOrCreateSealingKey loads or generates a persistent X25519 keypair under stateDir (0600)
// so graft-console can E2E-seal out-of-band secrets strictly for this agent instance.
func LoadOrCreateSealingKey(stateDir string) (priv *ecdh.PrivateKey, pubB64 string, err error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, "", errors.New("agent: stateDir is required for sealing key")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, "", err
	}
	keyPath := filepath.Join(stateDir, sealingKeyFileName)
	raw, err := atomicfile.ReadFileNoFollow(keyPath, 4096)
	if err == nil {
		defer clear(raw)
		priv, decErr := envelope.DecodeSealingPrivateKey(strings.TrimSpace(string(raw)))
		if decErr != nil {
			return nil, "", fmt.Errorf("agent: corrupted sealing key %q: %w", keyPath, decErr)
		}
		return priv, base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("agent: read sealing key %q: %w", keyPath, err)
	}
	priv, pubB64, err = envelope.GenerateSealingKeypair()
	if err != nil {
		return nil, "", err
	}
	enc := []byte(envelope.EncodeSealingPrivateKey(priv) + "\n")
	defer clear(enc)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("agent: mkdir state dir %q: %w", stateDir, err)
	}
	f, oErr := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if oErr != nil {
		if errors.Is(oErr, os.ErrExist) {
			return LoadOrCreateSealingKey(stateDir)
		}
		return nil, "", fmt.Errorf("agent: create sealing key %q: %w", keyPath, oErr)
	}
	if _, wErr := f.Write(enc); wErr != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return nil, "", fmt.Errorf("agent: write sealing key %q: %w", keyPath, wErr)
	}
	if sErr := f.Sync(); sErr != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return nil, "", fmt.Errorf("agent: sync sealing key %q: %w", keyPath, sErr)
	}
	if cErr := f.Close(); cErr != nil {
		return nil, "", fmt.Errorf("agent: close sealing key %q: %w", keyPath, cErr)
	}
	_ = atomicfile.SyncDir(stateDir)
	return priv, pubB64, nil
}

// SealedSecretEnvelope binds ticket identity and non-secret routing metadata inside the
// AEAD ciphertext so an untrusted relay cannot swap target_meta (e.g. host URL) or replay across tickets.
type SealedSecretEnvelope struct {
	TargetKind string         `json:"_target_kind"`
	TicketID   string         `json:"_ticket_id"`
	TargetMeta map[string]any `json:"_target_meta"`
	Payload    map[string]any `json:"payload"`
}

func normalizeJSONMap(in map[string]any) (map[string]any, error) {
	if len(in) == 0 {
		return map[string]any{}, nil
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

// OpenSealedSecret decrypts a SecretSealedPushEvent using priv, verifies canonical DomainInfo
// ("<target_kind>:<ticket_id>"), verifies embedded ticket/kind/target_meta authenticity inside
// the AEAD plaintext, and returns the authenticated targetMeta and secret payload.
func OpenSealedSecret(priv *ecdh.PrivateKey, ev protocol.SecretSealedPushEvent) (authMeta, payload map[string]any, err error) {
	if priv == nil {
		return nil, nil, errors.New("agent: sealing private key not initialized")
	}
	kind := strings.TrimSpace(ev.TargetKind)
	ticketID := strings.TrimSpace(ev.TicketID)
	if kind == "" || ticketID == "" {
		return nil, nil, errors.New("agent: sealed secret missing target_kind or ticket_id")
	}
	wantDomain := kind + ":" + ticketID
	if ev.DomainInfo != wantDomain {
		return nil, nil, fmt.Errorf("agent: sealed secret domain mismatch: got %q, want %q", ev.DomainInfo, wantDomain)
	}
	plain, err := envelope.OpenSealedBox(priv, wantDomain, ev.Box)
	if err != nil {
		return nil, nil, err
	}
	defer clear(plain)

	var env SealedSecretEnvelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return nil, nil, fmt.Errorf("agent: decode sealed secret payload: %w", err)
	}
	if env.TargetKind != kind || env.TicketID != ticketID {
		return nil, nil, errors.New("agent: sealed secret inner ticket/kind mismatch")
	}
	if env.Payload == nil {
		return nil, nil, errors.New("agent: sealed secret payload must be a JSON object")
	}
	innerMeta, err := normalizeJSONMap(env.TargetMeta)
	if err != nil {
		return nil, nil, fmt.Errorf("agent: normalize inner target_meta: %w", err)
	}
	outerMeta, err := normalizeJSONMap(ev.TargetMeta)
	if err != nil {
		return nil, nil, fmt.Errorf("agent: normalize outer target_meta: %w", err)
	}
	if !reflect.DeepEqual(innerMeta, outerMeta) {
		return nil, nil, errors.New("agent: sealed secret target_meta does not match authenticated envelope")
	}
	return innerMeta, env.Payload, nil
}
