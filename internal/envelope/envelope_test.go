package envelope

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net"
	"path/filepath"
	"testing"
)

func TestSealOpenRotateAndKeyHelpers(t *testing.T) {
	k1Hex := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	k2Hex := "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00112233445566778899aabbccddeeff"

	k1, err := DecodeMasterKey(k1Hex)
	if err != nil {
		t.Fatalf("DecodeMasterKey hex: %v", err)
	}
	k2, err := DecodeMasterKey(k2Hex)
	if err != nil {
		t.Fatalf("DecodeMasterKey k2: %v", err)
	}
	if _, err := DecodeMasterKey("short"); !errors.Is(err, ErrInvalidMasterKey) {
		t.Fatalf("expected ErrInvalidMasterKey, got %v", err)
	}
	if KeyID(k1) == "" || KeyID(k1) == KeyID(k2) || KeyID([]byte("short")) != "" {
		t.Fatalf("unexpected KeyID behavior: k1=%q k2=%q", KeyID(k1), KeyID(k2))
	}

	plain := []byte(`{"secret":"ok"}`)
	sealed, err := SealEnvelope(k1, "test-domain-v1", plain)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	got, err := OpenEnvelope(k1, "test-domain-v1", sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("OpenEnvelope = (%q, %v)", got, err)
	}
	if _, err := OpenEnvelope(k1, "wrong-domain", sealed); err == nil {
		t.Fatal("expected domain mismatch decrypt failure")
	}
	rot, usedPrev, err := OpenEnvelopeWithPrev(k2, k1, "test-domain-v1", sealed)
	if err != nil || !usedPrev || !bytes.Equal(rot, plain) {
		t.Fatalf("OpenEnvelopeWithPrev = (%q, %v, %v)", rot, usedPrev, err)
	}
	if _, err := SealEnvelope(nil, "d", plain); !errors.Is(err, ErrMasterKeyRequired) {
		t.Fatalf("expected ErrMasterKeyRequired, got %v", err)
	}

	keyPath := filepath.Join(t.TempDir(), "master.key")
	if _, src, err := EnsureAutoMasterKey(keyPath, false); !errors.Is(err, ErrMasterKeyRequired) || src != KeySourceUnconfigured {
		t.Fatalf("EnsureAutoMasterKey(false) = (%q, %v)", src, err)
	}
	gen, src, err := EnsureAutoMasterKey(keyPath, true)
	if err != nil || src != KeySourceLocalFile || len(gen) != 32 {
		t.Fatalf("EnsureAutoMasterKey(true) = (len=%d, %q, %v)", len(gen), src, err)
	}
	loaded, src, err := ResolveMasterKey("", keyPath, true)
	if err != nil || src != KeySourceLocalFile || !bytes.Equal(loaded, gen) {
		t.Fatalf("ResolveMasterKey reload mismatch: src=%q err=%v", src, err)
	}
	envKey, src, err := ResolveMasterKey(hex.EncodeToString(k2), keyPath, false)
	if err != nil || src != KeySourceEnv || !bytes.Equal(envKey, k2) {
		t.Fatalf("ResolveMasterKey env mismatch: src=%q err=%v", src, err)
	}
}

func TestSafeHTTPAndIPGuards(t *testing.T) {
	for _, blocked := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.6", "fd00:ec2::254", "0.0.0.1"} {
		if !IsDisallowedDialIP(net.ParseIP(blocked)) {
			t.Fatalf("expected %s blocked by IsDisallowedDialIP", blocked)
		}
	}
	if !IsDisallowedDialIP(nil) || !IsMetadataOrSpecialIP(nil) {
		t.Fatal("nil IP must be blocked")
	}
	if IsDisallowedDialIP(net.ParseIP("140.82.121.6")) {
		t.Fatal("public IP must remain allowed")
	}
	client := NewSafeHTTPClient(0)
	resp, err := client.Get("http://127.0.0.1:1/test")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected NewSafeHTTPClient to refuse loopback dial")
	}
}
