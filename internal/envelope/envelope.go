// Package envelope provides shared AES-256-GCM + HKDF-SHA256 encrypted JSON persistence
// primitives and SSRF-hardened outbound HTTP clients.
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/dervgen/graft-client/internal/atomicfile"
)

const (
	// KeySourceEnv indicates encryption uses GRAFT_KEY_ENCRYPTION_KEY.
	KeySourceEnv = "env"
	// KeySourceLocalFile indicates encryption uses an auto-generated local master.key file.
	KeySourceLocalFile = "local_file"
	// KeySourceUnconfigured indicates non-loopback mode lacks GRAFT_KEY_ENCRYPTION_KEY.
	KeySourceUnconfigured = "unconfigured"

	envelopeVersion = 1
)

var (
	// ErrMasterKeyRequired is returned when non-loopback mode attempts writes without GRAFT_KEY_ENCRYPTION_KEY.
	ErrMasterKeyRequired = errors.New("keyring: GRAFT_KEY_ENCRYPTION_KEY is required in non-loopback mode")
	// ErrInvalidMasterKey is returned when the configured encryption key cannot decode to 32 bytes.
	ErrInvalidMasterKey = errors.New("keyring: master key must decode to 32 bytes (64 hex chars or base64)")
)

// Envelope represents an AES-256-GCM + HKDF-SHA256 encrypted JSON persistence file.
type Envelope struct {
	Version    int    `json:"version"`
	KeyID      string `json:"key_id,omitempty"`
	KDF        string `json:"kdf"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// KeyID returns a non-secret 8-hex-char identifier derived from masterKey for rotation observability.
func KeyID(masterKey []byte) string {
	if len(masterKey) != 32 {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte("graft-key-id-v1:"))
	_, _ = h.Write(masterKey)
	return hex.EncodeToString(h.Sum(nil)[:4])
}

// ResolveMasterKey loads a 32-byte encryption key from rawKey, or auto-generates/loads
// masterKeyFilePath when allowAutoKeyFile is enabled.
func ResolveMasterKey(rawKey, masterKeyFilePath string, allowAutoKeyFile bool) (key []byte, source string, err error) {
	if trimmed := strings.TrimSpace(rawKey); trimmed != "" {
		decoded, decErr := DecodeMasterKey(trimmed)
		if decErr != nil {
			return nil, "", decErr
		}
		return decoded, KeySourceEnv, nil
	}
	if !allowAutoKeyFile {
		return nil, KeySourceUnconfigured, nil
	}
	data, readErr := atomicfile.ReadFileNoFollow(masterKeyFilePath, 4096)
	if readErr == nil {
		defer clear(data)
		decoded, decErr := DecodeMasterKey(strings.TrimSpace(string(data)))
		if decErr != nil {
			return nil, "", fmt.Errorf("load %s: %w", masterKeyFilePath, decErr)
		}
		return decoded, KeySourceLocalFile, nil
	}
	if errors.Is(readErr, os.ErrNotExist) {
		return nil, KeySourceLocalFile, nil
	}
	return nil, "", fmt.Errorf("read master key file: %w", readErr)
}

// EnsureAutoMasterKey generates and persists a 32-byte local master key when allowAutoKeyFile is true.
func EnsureAutoMasterKey(masterKeyFilePath string, allowAutoKeyFile bool) ([]byte, string, error) {
	if !allowAutoKeyFile {
		return nil, KeySourceUnconfigured, ErrMasterKeyRequired
	}
	if data, err := atomicfile.ReadFileNoFollow(masterKeyFilePath, 4096); err == nil {
		defer clear(data)
		decoded, decErr := DecodeMasterKey(strings.TrimSpace(string(data)))
		if decErr != nil {
			return nil, "", fmt.Errorf("load %s: %w", masterKeyFilePath, decErr)
		}
		return decoded, KeySourceLocalFile, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("read master key file: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(masterKeyFilePath), 0o700); err != nil {
		return nil, "", fmt.Errorf("mkdir master key dir: %w", err)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", fmt.Errorf("generate master key: %w", err)
	}
	hexKey := hex.EncodeToString(raw) + "\n"
	// Create a temp file with 0600 permissions, then atomically hard-link to masterKeyFilePath
	// using os.Link (which fails with os.ErrExist if another concurrent store/process won the race).
	tmp, err := os.CreateTemp(filepath.Dir(masterKeyFilePath), ".master-key-*.tmp")
	if err != nil {
		clear(raw)
		return nil, "", fmt.Errorf("create temp master key: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if chErr := tmp.Chmod(0o600); chErr != nil {
		_ = tmp.Close()
		clear(raw)
		return nil, "", fmt.Errorf("chmod temp master key: %w", chErr)
	}
	if _, wErr := tmp.WriteString(hexKey); wErr != nil {
		_ = tmp.Close()
		clear(raw)
		return nil, "", fmt.Errorf("write temp master key: %w", wErr)
	}
	if syncErr := tmp.Sync(); syncErr != nil {
		_ = tmp.Close()
		clear(raw)
		return nil, "", fmt.Errorf("sync temp master key: %w", syncErr)
	}
	if closeErr := tmp.Close(); closeErr != nil {
		clear(raw)
		return nil, "", fmt.Errorf("close temp master key: %w", closeErr)
	}
	if linkErr := os.Link(tmpPath, masterKeyFilePath); linkErr != nil {
		clear(raw)
		if errors.Is(linkErr, os.ErrExist) {
			data, rErr := atomicfile.ReadFileNoFollow(masterKeyFilePath, 4096)
			if rErr != nil {
				return nil, "", fmt.Errorf("read existing master key after race: %w", rErr)
			}
			defer clear(data)
			decoded, decErr := DecodeMasterKey(strings.TrimSpace(string(data)))
			if decErr != nil {
				return nil, "", fmt.Errorf("load %s: %w", masterKeyFilePath, decErr)
			}
			return decoded, KeySourceLocalFile, nil
		}
		return nil, "", fmt.Errorf("commit master key file: %w", linkErr)
	}
	if syncErr := atomicfile.SyncDir(filepath.Dir(masterKeyFilePath)); syncErr != nil {
		clear(raw)
		return nil, "", fmt.Errorf("sync master key dir: %w", syncErr)
	}
	return raw, KeySourceLocalFile, nil
}

// DecodeMasterKey decodes a 32-byte encryption key encoded as 64 hex characters or base64.
func DecodeMasterKey(raw string) ([]byte, error) {
	if len(raw) == 64 {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := enc.DecodeString(raw); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	return nil, ErrInvalidMasterKey
}

// SealEnvelope encrypts plain JSON bytes using HKDF-SHA256 + AES-256-GCM bound to domainInfo.
func SealEnvelope(masterKey []byte, domainInfo string, plain []byte) ([]byte, error) {
	if len(masterKey) != 32 {
		return nil, ErrMasterKeyRequired
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	derived, err := hkdf.Key(sha256.New, masterKey, salt, domainInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive encryption key: %w", err)
	}
	defer clear(derived)

	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plain, []byte(domainInfo))
	envBytes, err := json.MarshalIndent(Envelope{
		Version:    envelopeVersion,
		KeyID:      KeyID(masterKey),
		KDF:        "hkdf-sha256",
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal envelope: %w", err)
	}
	return append(envBytes, '\n'), nil
}

// OpenEnvelope decrypts an Envelope previously written with SealEnvelope.
func OpenEnvelope(masterKey []byte, domainInfo string, raw []byte) ([]byte, error) {
	plain, _, err := OpenEnvelopeWithPrev(masterKey, nil, domainInfo, raw)
	return plain, err
}

// OpenEnvelopeWithPrev attempts decryption with masterKey first, falling back to prevKey when provided
// so operators can perform lossless zero-downtime key rotation (re-encrypting with masterKey on startup).
func OpenEnvelopeWithPrev(masterKey, prevKey []byte, domainInfo string, raw []byte) (plain []byte, usedPrev bool, err error) {
	if len(masterKey) != 32 {
		return nil, false, ErrMasterKeyRequired
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, false, fmt.Errorf("decode keyring envelope: %w", err)
	}
	if env.Version != envelopeVersion || env.KDF != "hkdf-sha256" {
		return nil, false, fmt.Errorf("unsupported keyring envelope version %d / kdf %q", env.Version, env.KDF)
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, false, fmt.Errorf("decode salt: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, false, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, false, fmt.Errorf("decode ciphertext: %w", err)
	}

	plain, err = openEnvelopeWithKey(masterKey, domainInfo, salt, nonce, ciphertext)
	if err == nil {
		return plain, false, nil
	}
	if len(prevKey) == 32 {
		if prevPlain, prevErr := openEnvelopeWithKey(prevKey, domainInfo, salt, nonce, ciphertext); prevErr == nil {
			return prevPlain, true, nil
		}
	}
	return nil, false, err
}

func openEnvelopeWithKey(key []byte, domainInfo string, salt, nonce, ciphertext []byte) ([]byte, error) {
	derived, err := hkdf.Key(sha256.New, key, salt, domainInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	defer clear(derived)

	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid keyring nonce length %d (expected %d)", len(nonce), gcm.NonceSize())
	}
	if len(salt) != 32 {
		return nil, fmt.Errorf("invalid keyring salt length %d (expected 32)", len(salt))
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(domainInfo))
	if err != nil {
		return nil, fmt.Errorf("decrypt keyring state (wrong key or corrupt file): %w", err)
	}
	return plain, nil
}

var (
	awsIPv6IMDS        = net.ParseIP("fd00:ec2::254")
	ipv4ThisNetworkNet = func() *net.IPNet {
		_, n, _ := net.ParseCIDR("0.0.0.0/8")
		return n
	}()
)

// IsMetadataOrSpecialIP returns true for link-local (including cloud metadata 169.254.169.254
// and AWS IPv6 IMDS fd00:ec2::254), RFC 1122 0.0.0.0/8, unspecified, or multicast IP addresses.
func IsMetadataOrSpecialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if awsIPv6IMDS != nil && ip.Equal(awsIPv6IMDS) {
		return true
	}
	if ipv4ThisNetworkNet != nil && ipv4ThisNetworkNet.Contains(ip) {
		return true
	}
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// WriteAtomic0600 atomically writes data to target with 0600 file permissions and fsyncs the parent directory.
func WriteAtomic0600(target string, data []byte) error {
	return atomicfile.WriteFile0600(target, data)
}
