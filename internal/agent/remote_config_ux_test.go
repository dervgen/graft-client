package agent

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
)

func TestApplyRemoteConfigSyncHonorsUXFirstAndLocalHardLock(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	base := DefaultConfig()
	base.AgentID = "agt_test"
	base.ConsoleURL = "https://console.example.com"
	base.DataDir = dir
	base.Capabilities.AllowRemoteConfig = true
	base.MaxExecConcurrency = 2

	// 1. Default strict event rejects Tier 2 expansion (max_exec_concurrency 2 -> 4).
	strictEv := protocol.ConfigSyncEvent{
		Revision: 1,
		Patch:    map[string]any{"max_exec_concurrency": float64(4)},
	}
	_, ack := ApplyRemoteConfigSync(cfgPath, base, 0, strictEv, false)
	if ack.Status != "rejected" || ack.ErrorCode != string(toolspec.ErrCodeConfigProposalReq) {
		t.Fatalf("expected strict Tier 2 rejection, got %+v", ack)
	}

	// 2. UX-first event applies Tier 2 expansion when local manual lock is not set.
	uxEv := protocol.ConfigSyncEvent{
		Revision:         1,
		Patch:            map[string]any{"max_exec_concurrency": float64(4)},
		AutoApproveTier2: true,
	}
	next, ack := ApplyRemoteConfigSync(cfgPath, base, 0, uxEv, false)
	if ack.Status == "rejected" || next.MaxExecConcurrency != 4 {
		t.Fatalf("expected UX-first Tier 2 apply, got ack=%+v maxExec=%d", ack, next.MaxExecConcurrency)
	}

	// 3. Explicit local remote_config_max_auto_tier=0 overrides cloud AutoApproveTier2.
	zero := 0
	locked := base
	locked.RemoteConfigMaxAutoTier = &zero
	_, ack = ApplyRemoteConfigSync(cfgPath, locked, 0, uxEv, false)
	if ack.Status != "rejected" || ack.ErrorCode != string(toolspec.ErrCodeConfigProposalReq) {
		t.Fatalf("expected local max_auto_tier=0 to block cloud AutoApproveTier2, got %+v", ack)
	}

	// 4. SecretModeWarn allows transient plugin secret in live sync (with AutoApproveTier2) while ConfigToSnapshotMap strips it.
	rawKey := "sk-1234567890abcdefghijklmnop"
	secEv := protocol.ConfigSyncEvent{
		Revision:         2,
		SecretMode:       string(configspec.SecretModeWarn),
		AutoApproveTier2: true,
		Patch: map[string]any{
			"plugins": map[string]any{
				"demo": map[string]any{
					"env": map[string]any{"API_TOKEN": rawKey},
				},
			},
		},
	}
	afterSec, ack := ApplyRemoteConfigSync(cfgPath, next, 1, secEv, false)
	if ack.Status == "rejected" {
		t.Fatalf("expected SecretModeWarn apply to succeed, got %+v", ack)
	}
	if strings.Contains(ack.SnapshotJSON, rawKey) {
		t.Fatalf("snapshot ACK leaked raw secret: %s", ack.SnapshotJSON)
	}
	_ = afterSec

	// 4b. SecretModeWarn alone must NOT bypass Tier 2 approval when AutoApproveTier2 is false.
	secNoAuto := secEv
	secNoAuto.AutoApproveTier2 = false
	if _, noAutoAck := ApplyRemoteConfigSync(cfgPath, next, 1, secNoAuto, false); noAutoAck.Status != "rejected" || noAutoAck.ErrorCode != string(toolspec.ErrCodeConfigProposalReq) {
		t.Fatalf("expected SecretModeWarn without AutoApproveTier2 to require proposal for Tier 2 patch, got %+v", noAutoAck)
	}

	// 5. Tier 3 allow_unsandboxed_exec false->true remains permanently rejected even with AutoApproveTier2.
	unsandboxEv := protocol.ConfigSyncEvent{
		Revision:         3,
		AutoApproveTier2: true,
		SecretMode:       string(configspec.SecretModeWarn),
		Patch:            map[string]any{"allow_unsandboxed_exec": true},
	}
	_, ack = ApplyRemoteConfigSync(cfgPath, next, 2, unsandboxEv, false)
	if ack.Status != "rejected" || ack.ErrorCode != string(toolspec.ErrCodeConfigImmutable) {
		t.Fatalf("expected Tier 3 allow_unsandboxed_exec immutable reject, got %+v", ack)
	}
}
