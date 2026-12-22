package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/atomicfile"
)

const (
	autoRotateMinRetryInterval = time.Hour
)

// AuthKeyRegisterResponse mirrors the control plane response for pre-auth key registration.
type AuthKeyRegisterResponse struct {
	protocol.DeviceTokenResponse
	Ephemeral      bool     `json:"ephemeral,omitempty"`
	ApprovalStatus string   `json:"approval_status,omitempty"`
	Tags           []string `json:"tags,omitempty"`
}

// ReadAuthKeyFile reads a gkey1_* pre-auth key from path without following symlinks.
func ReadAuthKeyFile(path string) (string, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return "", errors.New("agent: auth key file path is required")
	}
	raw, err := atomicfile.ReadFileNoFollow(clean, 4096)
	if err != nil {
		return "", fmt.Errorf("agent: read auth key file %q: %w", clean, err)
	}
	key := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(key, protocol.AuthKeyPrefix) {
		return "", errors.New("agent: auth key must start with " + protocol.AuthKeyPrefix)
	}
	return key, nil
}

// RegisterWithAuthKey registers a headless graft-agent using a gkey1_* pre-auth key.
// The key is transmitted in the Authorization header (never in URL query parameters).
func RegisterWithAuthKey(ctx context.Context, consoleURL, rawKey string, req protocol.AuthKeyRegisterRequest) (AuthKeyRegisterResponse, error) {
	base, err := protocol.ValidateConsoleURL(consoleURL)
	if err != nil {
		return AuthKeyRegisterResponse{}, err
	}
	key := strings.TrimSpace(rawKey)
	if !strings.HasPrefix(key, protocol.AuthKeyPrefix) {
		return AuthKeyRegisterResponse{}, errors.New("agent: auth key must start with " + protocol.AuthKeyPrefix)
	}
	// Never duplicate secret auth_key in JSON body when sending Authorization: Bearer.
	req.AuthKey = ""
	var resp AuthKeyRegisterResponse
	if err := doJSON(ctx, newAgentHTTPClient(15*time.Second), http.MethodPost, base+"/api/v1/agent/register/auth-key", key, req, &resp); err != nil {
		return AuthKeyRegisterResponse{}, err
	}
	if !strings.HasPrefix(resp.Token, protocol.AgentTokenPrefix) {
		return AuthKeyRegisterResponse{}, errors.New("agent: console returned invalid device token")
	}
	return resp, nil
}

// RotateTokenWithVerify requests a new gagt1_* token, writes it atomically to <tokenFile>.next (0600),
// verifies it via a lightweight heartbeat, and only then atomically renames it over tokenFile.
// On verification failure, <tokenFile>.next is removed and the original tokenFile stays untouched.
func RotateTokenWithVerify(ctx context.Context, consoleURL, tokenFile, curToken string, cli *http.Client) (protocol.TokenRotateResponse, error) {
	base, err := protocol.ValidateConsoleURL(consoleURL)
	if err != nil {
		return protocol.TokenRotateResponse{}, err
	}
	tokFile := strings.TrimSpace(tokenFile)
	if tokFile == "" {
		return protocol.TokenRotateResponse{}, errors.New("agent: token_file is required for rotation")
	}
	if cli == nil {
		cli = newAgentHTTPClient(15 * time.Second)
	}
	var rot protocol.TokenRotateResponse
	if err := doJSON(ctx, cli, http.MethodPost, base+"/api/v1/agent/token/rotate", strings.TrimSpace(curToken), map[string]any{}, &rot); err != nil {
		return protocol.TokenRotateResponse{}, fmt.Errorf("agent: token rotate request: %w", err)
	}
	if !strings.HasPrefix(rot.Token, protocol.AgentTokenPrefix) {
		return protocol.TokenRotateResponse{}, errors.New("agent: console returned invalid rotated token")
	}
	nextPath := tokFile + ".next"
	if err := atomicfile.WriteFile0600(nextPath, []byte(rot.Token+"\n")); err != nil {
		return protocol.TokenRotateResponse{}, fmt.Errorf("agent: write staged token %q: %w", nextPath, err)
	}
	var hbResp protocol.AgentHeartbeatResponse
	if err := doJSON(ctx, cli, http.MethodPost, base+"/api/v1/agent/heartbeat", rot.Token, protocol.AgentHeartbeatRequest{
		CapVer: protocol.CapVerCurrent,
	}, &hbResp); err != nil {
		_ = os.Remove(nextPath)
		return protocol.TokenRotateResponse{}, fmt.Errorf("agent: rotated token verification failed (kept existing token): %w", err)
	}
	if !hbResp.OK {
		_ = os.Remove(nextPath)
		return protocol.TokenRotateResponse{}, errors.New("agent: rotated token heartbeat returned ok=false (kept existing token)")
	}
	if err := os.Rename(nextPath, tokFile); err != nil {
		_ = os.Remove(nextPath)
		return protocol.TokenRotateResponse{}, fmt.Errorf("agent: commit rotated token %q: %w", tokFile, err)
	}
	return rot, nil
}
