package agent_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	solumerrors "github.com/dervgen/solum/core/errors"
	solummcp "github.com/dervgen/solum/mcp"
	"github.com/dervgen/solum/mcp/mcptest"
	"github.com/dervgen/solum/testkit/assert"
	"github.com/dervgen/solum/testkit/contract"
	"github.com/dervgen/solum/testkit/jwt"
)

func TestGraftClientSolumTestkit_PluginMCPv031AndLocalAPIContract(t *testing.T) {
	t.Parallel()

	oidc := jwt.NewFakeOIDC(t)
	const resourceURI = "https://plugin.example.com/mcp"

	tokDevA := oidc.MintRS256(t, jwt.TokenOptions{
		Subject:  "dev_a",
		Issuer:   oidc.Issuer(),
		Audience: resourceURI,
		Scopes:   []string{"mcp:tools:read"},
	})
	tokDevB := oidc.MintRS256(t, jwt.TokenOptions{
		Subject:  "dev_b",
		Issuer:   oidc.Issuer(),
		Audience: resourceURI,
		Scopes:   []string{"mcp:tools:read"},
	})
	tokForbiddenInternal := oidc.MintRS256(t, jwt.TokenOptions{
		Subject:  "dev_internal",
		Issuer:   oidc.Issuer(),
		Audience: resourceURI,
		Scopes:   []string{"internal:admin"},
	})

	validator := solummcp.NewJWTValidator(solummcp.JWTValidatorConfig{
		JWKSURL:              oidc.JWKSURL(),
		JWKSHTTPClient:       http.DefaultClient,
		ExpectedIssuer:       oidc.Issuer(),
		ExpectedAudience:     resourceURI,
		ForbidInternalScopes: true,
	})
	disp := solummcp.DispatcherFunc(func(_ context.Context, _ solummcp.CallContext, req solummcp.RPCRequest) (any, *solummcp.RPCError) {
		if req.Method == "tools/list" {
			return map[string]any{
				"tools": []solummcp.Tool{{Name: "plugin_ping", Description: "Verify remote plugin health"}},
			}, nil
		}
		return map[string]any{"ok": true}, nil
	})
	pluginHandler := solummcp.NewHandler(solummcp.Config{
		Validator:            validator,
		Dispatcher:           disp,
		ReadOnlyDispatcher:   disp,
		ServerName:           "graft-plugin-upstream",
		ServerVersion:        "1.13.1",
		ResourceURI:          resourceURI,
		AuthorizationServers: []string{oidc.Issuer()},
		RequireAuth:          true,
	})
	pluginMux := http.NewServeMux()
	pluginMux.HandleFunc("GET /.well-known/oauth-protected-resource", pluginHandler.ServeProtectedResourceMetadata)
	pluginMux.HandleFunc("/mcp", pluginHandler.ServeMCP)
	pluginSrv := httptest.NewServer(pluginMux)
	defer pluginSrv.Close()

	mcptest.RunComplianceSuite(t, pluginSrv.URL+"/mcp", mcptest.ComplianceOptions{
		BearerToken:         tokDevA,
		OtherTenantToken:    tokDevB,
		ForbiddenScopeToken: tokForbiddenInternal,
		MetadataURL:         pluginSrv.URL + "/.well-known/oauth-protected-resource",
		ProtocolVersion:     solummcp.ProtocolVersion20260126,
		RequireAuth:         true,
		ExpectToolName:      "plugin_ping",
	})

	validTok := oidc.MintRS256(t, jwt.TokenOptions{Subject: "local_operator", Scopes: []string{"ui:status"}})
	lowScopeTok := oidc.MintRS256(t, jwt.TokenOptions{Subject: "local_guest", Scopes: []string{"none"}})

	uiMux := http.NewServeMux()
	uiMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	uiMux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	uiMux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("go_goroutines 14\ngraft_agent_active_tasks 0\n"))
	})
	uiMux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer " + validTok:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"paired"}`))
		case "Bearer " + lowScopeTok:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(solumerrors.Envelope{
				Error: solumerrors.ErrorBody{
					Code:         "ERR_UI_API_FORBIDDEN",
					Message:      "loopback ui-api scope denied",
					AgentFixHint: "supply the 16+ byte loopback ui-api token via stdin when starting graft-agent ui-api",
				},
			})
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	uiSrv := httptest.NewServer(uiMux)
	defer uiSrv.Close()

	contract.RunHTTPBaselineSuite(t, contract.HTTPBaselineConfig{BaseURL: uiSrv.URL, CheckMetrics: true})
	contract.RunAuthSecuritySuite(t, contract.AuthSecurityConfig{
		BaseURL:             uiSrv.URL,
		ValidToken:          validTok,
		InsufficientScope:   lowScopeTok,
		AlgNoneToken:        oidc.MintAlgNone(t, jwt.TokenOptions{Subject: "attacker"}),
		ExpiredToken:        oidc.MintExpired(t, jwt.TokenOptions{Subject: "expired"}),
		HS256DowngradeToken: oidc.MintHS256(t, "hs256-key", jwt.TokenOptions{Subject: "downgrade"}),
		ProtectedEndpoints:  []contract.Endpoint{{Method: http.MethodGet, Path: "/api/v1/status"}},
	})

	errBody, _ := json.Marshal(solumerrors.Envelope{
		Error: solumerrors.ErrorBody{
			Code:         "ERR_PLUGIN_HTTPS_REQUIRED",
			Message:      "non-loopback streamable_http plugin requires https",
			AgentFixHint: "configure an https:// endpoint URL for non-loopback streamable_http plugins",
		},
	})
	assert.ErrorEnvelope(t, errBody, assert.ErrorEnvelopeCheck{
		ExpectedCode:   "ERR_PLUGIN_HTTPS_REQUIRED",
		RequireFixHint: true,
	})

	tpHdr, tid := assert.NewTraceparent()
	assert.TraceContinuity(t, []string{"graft-agent", "plugin-host"}, map[string]string{
		"graft-agent": tpHdr,
		"plugin-host": "00-" + tid + "-1111111111111111-01",
	})

	before := assert.ParsePromMetrics("go_goroutines 14\ngraft_agent_active_tasks 0\n")
	after := assert.ParsePromMetrics("go_goroutines 14\ngraft_agent_active_tasks 0\n")
	assert.NoResourceLeaks(t, before, after, assert.LeakPolicy{
		MaxGoroutineDelta:  4,
		RequiredZeroGauges: []string{"graft_agent_active_tasks"},
	})
}
