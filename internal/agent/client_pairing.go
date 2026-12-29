package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strconv"
	"time"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/core/deviceauth"
)

func newDeviceAuthClient(cli *http.Client) *deviceauth.Client {
	return &deviceauth.Client{
		HTTPClient:      cli,
		ProtocolHeader:  "X-Graft-Protocol",
		ProtocolVersion: protocol.ProtocolVersion,
	}
}

func tokenRespFromDeviceAuth(in deviceauth.TokenResponse) protocol.DeviceTokenResponse {
	return protocol.DeviceTokenResponse{
		Token:     in.Token,
		TokenType: in.TokenType,
		DeviceID:  in.DeviceID,
		UserID:    in.UserID,
		MaxMode:   in.MaxMode,
		Scopes:    in.Scopes,
		ExpiresAt: in.ExpiresAt,
	}
}

// StartDevicePairing initiates RFC 8628-style pairing with graft-console.
func StartDevicePairing(ctx context.Context, consoleURL string, req protocol.DeviceCodeRequest) (protocol.DeviceCodeResponse, error) {
	base, err := deviceauth.ValidateServerURL(consoleURL)
	if err != nil {
		return protocol.DeviceCodeResponse{}, err
	}
	if req.OS == "" {
		req.OS = runtime.GOOS
	}
	if req.Arch == "" {
		req.Arch = runtime.GOARCH
	}
	cr, err := newDeviceAuthClient(newAgentHTTPClient(deviceauth.DefaultHTTPTimeout)).Start(ctx, base+"/api/v1/agent/device/code", req)
	if err != nil {
		return protocol.DeviceCodeResponse{}, err
	}
	return protocol.DeviceCodeResponse{
		DeviceCode:      cr.DeviceCode,
		UserCode:        cr.UserCode,
		VerificationURI: cr.VerificationURI,
		ExpiresIn:       cr.ExpiresIn,
		Interval:        cr.Interval,
	}, nil
}

// PollDevicePairingWithOptions polls until approved, denied, expired, or ctx expires.
func PollDevicePairingWithOptions(ctx context.Context, consoleURL, deviceCode string, opts deviceauth.PollOptions) (protocol.DeviceTokenResponse, error) {
	base, err := deviceauth.ValidateServerURL(consoleURL)
	if err != nil {
		return protocol.DeviceTokenResponse{}, err
	}
	tok, err := newDeviceAuthClient(newAgentHTTPClient(deviceauth.DefaultHTTPTimeout)).Poll(ctx, base+"/api/v1/agent/device/token", deviceCode, opts)
	if err != nil {
		return protocol.DeviceTokenResponse{}, err
	}
	return tokenRespFromDeviceAuth(tok), nil
}

// PollDevicePairing polls until the operator approves or denies the pairing code or ctx expires.
func PollDevicePairing(ctx context.Context, consoleURL, deviceCode string, interval time.Duration) (protocol.DeviceTokenResponse, error) {
	return PollDevicePairingWithOptions(ctx, consoleURL, deviceCode, deviceauth.PollOptions{Interval: interval})
}

// RevokeSelf asks graft-console to revoke the currently authenticated agent token.
func RevokeSelf(ctx context.Context, consoleURL, token string) error {
	base, err := deviceauth.ValidateServerURL(consoleURL)
	if err != nil {
		return err
	}
	return newDeviceAuthClient(newAgentHTTPClient(deviceauth.DefaultHTTPTimeout)).Revoke(ctx, base+"/api/v1/agent/logout", token)
}

func doJSON(ctx context.Context, cli *http.Client, method, url, bearer string, body any, dst any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr) //nolint:gosec // target URL is the configured authenticated control-plane endpoint
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Graft-Protocol", protocol.ProtocolVersion)
	req.Header.Set(protocol.HeaderCapVer, strconv.Itoa(protocol.CapVerCurrent))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := cli.Do(req) //nolint:gosec // target URL is the configured authenticated control-plane endpoint
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("agent read %s %s: %w", method, url, err)
	}
	if resp.StatusCode == http.StatusOK && looksLikeCaptivePortal(resp.Header.Get("Content-Type"), data) {
		return fmt.Errorf("agent http %s %s: unexpected HTML response (possible captive portal)", method, url)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return deviceauth.ParseAPIError(resp.StatusCode, data)
	}
	if dst != nil && len(data) > 0 {
		if err := json.Unmarshal(data, dst); err != nil {
			return fmt.Errorf("agent decode %s: %w", url, err)
		}
	}
	return nil
}
