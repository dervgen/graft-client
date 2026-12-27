package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/envelope"
)

func TestConfigSyncPanicAckUsesRejectedStatus(t *testing.T) {
	var mu sync.Mutex
	var got protocol.ConfigAckRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/config/ack" {
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&got)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	r, err := NewRunner(Config{ConsoleURL: srv.URL}, "gagt1_"+"test_token_123456", "1.3.0", stubExec{}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	r.applyConfigSyncEvent(context.Background(), protocol.ConfigSyncEvent{Revision: 4}, func(context.Context, protocol.ConfigSyncEvent) protocol.ConfigAckRequest {
		panic("boom")
	}, srv.URL, false)

	mu.Lock()
	defer mu.Unlock()
	if got.Revision != 4 || got.Status != "rejected" || got.ErrorCode != string(toolspec.ErrCodeInternalPanic) {
		t.Fatalf("unexpected panic ACK: %+v", got)
	}
	if r.AppliedConfigRevision() != 0 {
		t.Fatalf("panicked revision must not advance appliedConfigRev, got %d", r.AppliedConfigRevision())
	}
}

func TestConfigSyncPreservesPendingRestartFieldsAndPullsDesired(t *testing.T) {
	var mu sync.Mutex
	var acks []protocol.ConfigAckRequest
	var desiredCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/heartbeat":
			_ = json.NewEncoder(w).Encode(protocol.AgentHeartbeatResponse{DesiredConfigRev: 2})
		case "/api/v1/agent/config/desired":
			mu.Lock()
			desiredCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"events": []protocol.ConfigSyncEvent{
					{Revision: 1, Patch: map[string]any{"max_exec_concurrency": float64(2)}},
					{Revision: 2, Patch: map[string]any{"agent_name": "renamed"}},
				},
			})
		case "/api/v1/agent/config/ack":
			var a protocol.ConfigAckRequest
			_ = json.NewDecoder(r.Body).Decode(&a)
			mu.Lock()
			acks = append(acks, a)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	r, err := NewRunner(Config{ConsoleURL: srv.URL, DataDir: stateDir}, "gagt1_"+"test_token_123456", "1.3.0", stubExec{}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	r.SetRemoteConfigSupport("pub", false, nil, func(_ context.Context, ev protocol.ConfigSyncEvent) protocol.ConfigAckRequest {
		if ev.Revision == 1 {
			return protocol.ConfigAckRequest{
				Revision:              1,
				Status:                "pending_restart",
				RestartRequiredFields: []string{"max_exec_concurrency"},
			}
		}
		return protocol.ConfigAckRequest{Revision: 2, Status: "applied"}
	}, nil, nil)

	r.sendHeartbeat(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if desiredCalls != 1 || len(acks) != 2 {
		t.Fatalf("expected 1 desired pull and 2 sequential ACKs, got pulls=%d acks=%d", desiredCalls, len(acks))
	}
	if r.AppliedConfigRevision() != 2 {
		t.Fatalf("expected appliedConfigRev=2, got %d", r.AppliedConfigRevision())
	}
	r.mu.Lock()
	pending := slices.Clone(r.pendingRestartFields)
	r.mu.Unlock()
	if !slices.Equal(pending, []string{"max_exec_concurrency"}) {
		t.Fatalf("non-restart rev 2 must preserve pendingRestartFields, got %v", pending)
	}
}

func TestApplySealedSecretRunnerKindsGated(t *testing.T) {
	priv, pubB64, err := envelope.GenerateSealingKeypair()
	if err != nil {
		t.Fatalf("GenerateSealingKeypair: %v", err)
	}
	seal := func(kind, ticketID string, meta, payload map[string]any) protocol.SecretSealedPushEvent {
		di := kind + ":" + ticketID
		box, sErr := envelope.SealJSONToPublicKey(pubB64, di, SealedSecretEnvelope{
			TargetKind: kind,
			TicketID:   ticketID,
			TargetMeta: meta,
			Payload:    payload,
		})
		if sErr != nil {
			t.Fatalf("SealJSONToPublicKey: %v", sErr)
		}
		return protocol.SecretSealedPushEvent{
			TicketID:   ticketID,
			TargetKind: kind,
			TargetMeta: meta,
			DomainInfo: di,
			Box:        box,
		}
	}

	evSSH := seal("ssh_key", "stki_ssh1", map[string]any{"name": "box"}, map[string]any{"private_key_pem": "dummy"})
	if err := ApplySealedSecret(context.Background(), evSSH, Config{Capabilities: CapabilitiesConfig{AgentCapabilities: protocol.AgentCapabilities{AllowRemoteConfig: true}}}, priv, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "allow_ssh=false") {
		t.Fatalf("expected allow_ssh=false gate error, got %v", err)
	}
	if err := ApplySealedSecret(context.Background(), evSSH, Config{Capabilities: CapabilitiesConfig{AgentCapabilities: protocol.AgentCapabilities{AllowRemoteConfig: true, AllowSSH: true}}}, priv, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "remote runner store unavailable") {
		t.Fatalf("expected nil rrStore error for ssh_key, got %v", err)
	}

	evColab := seal("colab_adc", "stki_colab1", map[string]any{"alias": "c1"}, map[string]any{"credentials_json": "{}"})
	if err := ApplySealedSecret(context.Background(), evColab, Config{Capabilities: CapabilitiesConfig{AgentCapabilities: protocol.AgentCapabilities{AllowRemoteConfig: true}}}, priv, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "allow_colab=false") {
		t.Fatalf("expected allow_colab=false gate error, got %v", err)
	}
	if err := ApplySealedSecret(context.Background(), evColab, Config{Capabilities: CapabilitiesConfig{AgentCapabilities: protocol.AgentCapabilities{AllowRemoteConfig: true, AllowColab: true}}}, priv, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "remote runner store unavailable") {
		t.Fatalf("expected nil rrStore error for colab_adc, got %v", err)
	}
}
