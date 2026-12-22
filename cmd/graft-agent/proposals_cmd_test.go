package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
)

func TestCmdProposalsListAndDecideWithTokenFile(t *testing.T) {
	var approved bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agent/config/proposals":
			if r.Header.Get("Authorization") != "Bearer gagt1_"+"cli_tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proposals": []agent.ConfigProposalItem{
					{ID: "cfgp_cli1", Status: "pending", RiskTier: 2, ExpiresAt: time.Now().Add(time.Minute)},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/me/config-proposals/cfgp_cli1/approve":
			if r.Header.Get("Authorization") != "Bearer op_cli_tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			approved = true
			_ = json.NewEncoder(w).Encode(agent.ConfigProposalItem{ID: "cfgp_cli1", Status: "approved"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	tokPath := filepath.Join(dir, "token")
	if err := agent.SaveToken(tokPath, "gagt1_"+"cli_tok"); err != nil {
		t.Fatalf("SaveToken: %v", err)
	}
	opTokPath := filepath.Join(dir, "op.tok")
	if err := os.WriteFile(opTokPath, []byte("op_cli_tok\n"), 0o600); err != nil {
		t.Fatalf("write op token: %v", err)
	}
	cfg := agent.DefaultConfig()
	cfg.ConsoleURL = srv.URL
	cfg.DataDir = dir
	cfg.TokenFile = tokPath
	cfg.AllowedRoots = []string{dir}
	cfgPath := filepath.Join(dir, "agent.json")
	if err := agent.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	if err := cmdProposals([]string{"list", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("cmdProposals list: %v", err)
	}
	if err := cmdProposals([]string{"approve", "--config", cfgPath, "cfgp_cli1"}); err != nil {
		t.Fatalf("cmdProposals approve without token (browser hint) failed: %v", err)
	}
	if approved {
		t.Fatal("must not call approve endpoint without operator token")
	}
	if err := cmdProposals([]string{"approve", "--config", cfgPath, "--token-file", opTokPath, "cfgp_cli1"}); err != nil {
		t.Fatalf("cmdProposals approve with token file: %v", err)
	}
	if !approved {
		t.Fatal("expected approve endpoint to be called with operator token")
	}
	if err := cmdProposals([]string{"approve", "--config", cfgPath, "../bad"}); err == nil || !strings.Contains(err.Error(), "invalid proposal_id") {
		t.Fatalf("expected invalid proposal_id error, got %v", err)
	}
}
