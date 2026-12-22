package agent

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	enc := envelope.EncodeSealingPrivateKey(priv) + "\n"
	if err := atomicfile.WriteFile0600(keyPath, []byte(enc)); err != nil {
		return nil, "", fmt.Errorf("agent: persist sealing key %q: %w", keyPath, err)
	}
	return priv, pubB64, nil
}

// OpenSealedSecret decrypts a SecretSealedPushEvent using priv and decodes its JSON map.
// Callers must discard/zero secret values immediately after persisting to encrypted vaults.
func OpenSealedSecret(priv *ecdh.PrivateKey, ev protocol.SecretSealedPushEvent) (map[string]any, error) {
	if priv == nil {
		return nil, errors.New("agent: sealing private key not initialized")
	}
	plain, err := envelope.OpenSealedBox(priv, ev.DomainInfo, ev.Box)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	var out map[string]any
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, fmt.Errorf("agent: decode sealed secret payload: %w", err)
	}
	if out == nil {
		return nil, errors.New("agent: sealed secret payload must be a JSON object")
	}
	return out, nil
}
