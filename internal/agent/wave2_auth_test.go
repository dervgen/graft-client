package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
)

func TestReadAuthKeyFileAndRegisterWithAuthKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "auth.key")
	fakeKey := protocol.AuthKeyPrefix + "0123456789abcdef0123456789abcdef"
	fakeTok := protocol.AgentTokenPrefix + "registeredtoken1234567890"
	if err := os.WriteFile(keyPath, []byte(fakeKey+"\n"), 0o600); err != nil {
		t.Fatalf("write auth key: %v", err)
	}
	gotKey, err := ReadAuthKeyFile(keyPath)
	if err != nil || gotKey != fakeKey {
		t.Fatalf("ReadAuthKeyFile got=%q err=%v", gotKey, err)
	}

	var gotBearer string
	var gotReq protocol.AuthKeyRegisterRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/register/auth-key" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		gotBearer = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(AuthKeyRegisterResponse{
			DeviceTokenResponse: protocol.DeviceTokenResponse{
				Token:     fakeTok,
				TokenType: "Bearer",
				DeviceID:  "agt_ephem",
				UserID:    "usr_1",
				MaxMode:   "read",
			},
			Ephemeral:      true,
			ApprovalStatus: "pending",
		})
	}))
	defer ts.Close()

	resp, err := RegisterWithAuthKey(context.Background(), ts.URL, gotKey, protocol.AuthKeyRegisterRequest{
		Name:      "ci-node",
		Ephemeral: true,
		AuthKey:   "should-be-cleared-from-body",
	})
	if err != nil {
		t.Fatalf("RegisterWithAuthKey: %v", err)
	}
	if gotBearer != "Bearer "+fakeKey || gotReq.AuthKey != "" {
		t.Fatalf("expected key in Authorization header only, hdr=%q bodyKey=%q", gotBearer, gotReq.AuthKey)
	}
	if resp.DeviceID != "agt_ephem" || !resp.Ephemeral || resp.ApprovalStatus != "pending" {
		t.Fatalf("unexpected register response: %+v", resp)
	}
}

func TestRotateTokenWithVerifySuccessAndFailureRollback(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "agent.token")
	oldTok := protocol.AgentTokenPrefix + "oldtoken1234567890"
	newTok := protocol.AgentTokenPrefix + "newtoken1234567890"
	if err := os.WriteFile(tokPath, []byte(oldTok+"\n"), 0o600); err != nil {
		t.Fatalf("write old token: %v", err)
	}

	// 1. Heartbeat verification failure must leave existing token intact and remove .next.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/token/rotate":
			_ = json.NewEncoder(w).Encode(protocol.TokenRotateResponse{
				Token:              newTok,
				TokenType:          "Bearer",
				DeviceID:           "agt_1",
				ExpiresAt:          time.Now().UTC().Add(180 * 24 * time.Hour),
				PrevTokenExpiresAt: time.Now().UTC().Add(24 * time.Hour),
			})
		case "/api/v1/agent/heartbeat":
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}
	}))
	defer failSrv.Close()

	if _, err := RotateTokenWithVerify(context.Background(), failSrv.URL, tokPath, oldTok, failSrv.Client()); err == nil {
		t.Fatalf("expected rotation to fail when heartbeat verify returns 401")
	}
	if raw, _ := os.ReadFile(tokPath); strings.TrimSpace(string(raw)) != oldTok {
		t.Fatalf("expected original token preserved after failed verify, got %q", string(raw))
	}
	if _, err := os.Stat(tokPath + ".next"); !os.IsNotExist(err) {
		t.Fatalf("expected staged .next file removed on verify failure")
	}

	// 2. Heartbeat verification success atomically commits new token.
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/token/rotate":
			if r.Header.Get("Authorization") != "Bearer "+oldTok {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.TokenRotateResponse{
				Token:              newTok,
				TokenType:          "Bearer",
				DeviceID:           "agt_1",
				ExpiresAt:          time.Now().UTC().Add(180 * 24 * time.Hour),
				PrevTokenExpiresAt: time.Now().UTC().Add(24 * time.Hour),
			})
		case "/api/v1/agent/heartbeat":
			if r.Header.Get("Authorization") != "Bearer "+newTok {
				http.Error(w, "expected new token", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{OK: true})
		}
	}))
	defer okSrv.Close()

	rot, err := RotateTokenWithVerify(context.Background(), okSrv.URL, tokPath, oldTok, okSrv.Client())
	if err != nil {
		t.Fatalf("RotateTokenWithVerify success case: %v", err)
	}
	if rot.Token != newTok {
		t.Fatalf("unexpected rotated token: %q", rot.Token)
	}
	if raw, _ := os.ReadFile(tokPath); strings.TrimSpace(string(raw)) != newTok {
		t.Fatalf("expected new token committed to token file, got %q", string(raw))
	}
}
