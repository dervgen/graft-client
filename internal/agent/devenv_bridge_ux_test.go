package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/toolspec"
)

func TestDevEnvBridgeRedactsCredentialsInResponses(t *testing.T) {
	adapter := newDevEnvBridgeAdapter(nil, t.TempDir(), false)
	rawProxy := "https://alice:superSecretProxyPass@proxy.example.com:8443"
	rawGoProxy := "https://bob:superSecretGoPass@goproxy.example.com,direct"

	// 1. Default strict context rejects embedded credentials.
	if _, err := adapter.HandleDevEnv(context.Background(), tools.DevEnvRequest{
		Action:     "proxy_set",
		HTTPSProxy: rawProxy,
	}); err == nil || !strings.Contains(err.Error(), "plaintext credentials") {
		t.Fatalf("expected strict mode to reject URL userinfo, got %v", err)
	}

	// 2. UX-first context allows setting URL userinfo, emits warnings, and ALWAYS redacts returned URLs.
	uxCtx, col := tools.WithExecutionPolicy(context.Background(), &tools.ExecutionPolicy{
		Posture:          "ux_first",
		PlaintextSecrets: "warn_and_allow",
	})
	setProxyRes, err := adapter.HandleDevEnv(uxCtx, tools.DevEnvRequest{
		Action:     "proxy_set",
		HTTPProxy:  rawProxy,
		HTTPSProxy: rawProxy,
	})
	if err != nil {
		t.Fatalf("ux_first proxy_set: %v", err)
	}
	prof, ok := setProxyRes.(devEnvPersistedProfile)
	if !ok || strings.Contains(prof.HTTPProxy, "superSecretProxyPass") || strings.Contains(prof.HTTPSProxy, "superSecretProxyPass") {
		t.Fatalf("proxy_set response leaked credentials: %#v", setProxyRes)
	}
	getProxyRes, err := adapter.HandleDevEnv(uxCtx, tools.DevEnvRequest{Action: "proxy_get"})
	if err != nil {
		t.Fatalf("proxy_get: %v", err)
	}
	gp := getProxyRes.(map[string]any)
	if strings.Contains(gp["http_proxy"].(string), "superSecretProxyPass") || strings.Contains(gp["https_proxy"].(string), "superSecretProxyPass") {
		t.Fatalf("proxy_get response leaked credentials: %#v", gp)
	}

	setMirrorRes, err := adapter.HandleDevEnv(uxCtx, tools.DevEnvRequest{
		Action:       "mirror_set",
		MirrorPreset: "custom",
		Mirrors:      map[string]string{"go": rawGoProxy},
	})
	if err != nil {
		t.Fatalf("ux_first mirror_set: %v", err)
	}
	mp := setMirrorRes.(devEnvPersistedProfile)
	if strings.Contains(mp.Mirrors["go"], "superSecretGoPass") {
		t.Fatalf("mirror_set response leaked GOPROXY credentials: %#v", mp.Mirrors)
	}
	getMirrorRes, err := adapter.HandleDevEnv(uxCtx, tools.DevEnvRequest{Action: "mirror_get"})
	if err != nil {
		t.Fatalf("mirror_get: %v", err)
	}
	gm := getMirrorRes.(map[string]any)["mirrors"].(map[string]string)
	if strings.Contains(gm["go"], "superSecretGoPass") {
		t.Fatalf("mirror_get response leaked GOPROXY credentials: %#v", gm)
	}

	warns := col.Snapshot()
	if len(warns) < 3 {
		t.Fatalf("expected >=3 plaintext warnings across proxy/mirror sets, got %+v", warns)
	}
	for _, w := range warns {
		if w.Code != toolspec.WarnPlaintextSecretTransmitted || strings.Contains(w.Message, "superSecret") {
			t.Fatalf("unexpected or leaking warning: %+v", w)
		}
	}
}
