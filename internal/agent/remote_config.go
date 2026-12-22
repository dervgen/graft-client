package agent

import (
	"context"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/toolspec"
)

// EnforcementMap honestly reports real OS enforcement guarantees for sandbox and resource limits.
func EnforcementMap(hasBwrap bool) map[string]string {
	mem := "advisory"
	tmpfs := "unsupported"
	if runtime.GOOS == "linux" && hasBwrap {
		mem = "systemd_run_cgroup_v2_or_advisory"
		tmpfs = "bwrap_tmpfs"
	}
	return map[string]string{
		"max_memory_mb":           mem,
		"tmpfs_mb":                tmpfs,
		"max_disk_gb":             "post_command_check",
		"command_timeout_seconds": "enforced",
		"max_exec_concurrency":    "enforced",
		"allowed_roots":           "host_path_jail",
		"allowed_commands":        "enforced",
	}
}

// ConfigToRedactedMap converts Config into a JSON-normalized map strictly stripped of secrets.
func ConfigToRedactedMap(cfg Config) map[string]any {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return map[string]any{}
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return map[string]any{}
	}
	return m
}

// BuildConfigSnapshot constructs the redacted configuration snapshot reported to graft-console.
func BuildConfigSnapshot(cfg Config, gitStore *GitHostStore, hasBwrap bool, sealingPubB64 string, appliedRev int64, restartFields []string) protocol.ConfigSnapshot {
	var gitBriefs []protocol.GitAccountBrief
	if gitStore != nil {
		for _, acc := range gitStore.List() {
			gitBriefs = append(gitBriefs, protocol.GitAccountBrief{
				ID:            acc.ID,
				Provider:      string(acc.Provider),
				Host:          acc.Host,
				Label:         acc.Label,
				MaskedHint:    acc.MaskedHint,
				Username:      acc.Username,
				RepoAllowlist: acc.RepoAllowlist,
				IsDefault:     acc.IsDefault,
				Status:        acc.Status,
				LastError:     acc.LastError,
				UpdatedAt:     acc.UpdatedAt,
			})
		}
	}
	var catalogIDs []string
	if cat, err := LoadPluginCatalog(); err == nil {
		for _, p := range cat.Presets {
			catalogIDs = append(catalogIDs, p.ID)
		}
	}
	return protocol.ConfigSnapshot{
		Config:                ConfigToRedactedMap(cfg),
		AppliedRevision:       appliedRev,
		SealingPubkey:         sealingPubB64,
		EnforcementMap:        EnforcementMap(hasBwrap),
		RestartRequiredFields: restartFields,
		GitAccounts:           gitBriefs,
		CommandProfiles:       tools.DefaultEnabledProfileIDs(),
		PluginCatalogIDs:      catalogIDs,
		UpdatedAt:             time.Now().UTC(),
	}
}

// ApplyRemoteConfigSync enforces local allow_remote_config, zero-secret, Tier 0-3 risk policy,
// and ValidateConfig before atomically persisting an incoming ConfigSyncEvent to agent.json.
func ApplyRemoteConfigSync(cfgPath string, current Config, ev protocol.ConfigSyncEvent, hasBwrap bool) (Config, protocol.ConfigAckRequest) {
	ack := protocol.ConfigAckRequest{
		Revision:       ev.Revision,
		EnforcementMap: EnforcementMap(hasBwrap),
	}
	if !current.Capabilities.AllowRemoteConfig {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeRemoteConfigDisabled)
		ack.Error = "remote configuration is disabled on this agent (capabilities.allow_remote_config=false)"
		return current, ack
	}
	if ev.Revision <= 0 || len(ev.Patch) == 0 {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeConfigValidation)
		ack.Error = "invalid config_sync revision or empty patch"
		return current, ack
	}
	baseMap := ConfigToRedactedMap(current)
	plan := configspec.ClassifyConfigPatch(baseMap, ev.Patch)
	if plan.SecretBlocked {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeSecretPolicyBlocked)
		ack.Error = strings.Join(plan.Errors, "; ")
		return current, ack
	}
	if plan.MaxTier == configspec.TierImmutable {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeConfigImmutable)
		ack.Error = strings.Join(plan.Errors, "; ")
		return current, ack
	}
	if !plan.Valid {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeConfigValidation)
		ack.Error = strings.Join(plan.Errors, "; ")
		return current, ack
	}
	maxAuto := current.RemoteConfigMaxAutoTier
	if maxAuto == 0 {
		maxAuto = 1
	}
	if int(plan.MaxTier) > maxAuto && strings.TrimSpace(ev.ProposalID) == "" {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeConfigProposalReq)
		ack.Error = "boundary-expanding config change requires an out-of-band approved proposal_id"
		return current, ack
	}

	mergedRaw, err := json.Marshal(plan.Merged)
	if err != nil {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeConfigValidation)
		ack.Error = err.Error()
		return current, ack
	}
	var next Config
	if err := json.Unmarshal(mergedRaw, &next); err != nil {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeConfigValidation)
		ack.Error = err.Error()
		return current, ack
	}
	// Preserve host-locked identity fields verbatim regardless of patch contents.
	next.AgentID = current.AgentID
	next.TokenFile = current.TokenFile
	next.ConsoleURL = current.ConsoleURL
	next.DataDir = current.DataDir
	if next.AllowUnsandboxed && !current.AllowUnsandboxed {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeConfigImmutable)
		ack.Error = "allow_unsandboxed_exec cannot be enabled remotely"
		return current, ack
	}
	if err := ValidateConfig(next); err != nil {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeConfigValidation)
		ack.Error = err.Error()
		return current, ack
	}
	if err := SaveConfig(cfgPath, next); err != nil {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeInternal)
		ack.Error = err.Error()
		return current, ack
	}
	ack.RestartRequiredFields = plan.RestartRequiredFields
	if len(plan.RestartRequiredFields) > 0 {
		ack.Status = "pending_restart"
	} else {
		ack.Status = "applied"
	}
	if snapBytes, mErr := json.Marshal(ConfigToRedactedMap(next)); mErr == nil {
		ack.SnapshotJSON = string(snapBytes)
	}
	return next, ack
}

// ApplySealedSecret decrypts an E2E-sealed secret envelope and persists it directly into the
// local encrypted git-hosts.enc or remoterun vault without ever writing plaintext to disk logs.
func ApplySealedSecret(ctx context.Context, ev protocol.SecretSealedPushEvent, priv *ecdh.PrivateKey, gitStore *GitHostStore, rrStore *remoterun.Store) error {
	payload, err := OpenSealedSecret(priv, ev)
	if err != nil {
		return err
	}
	defer func() {
		for k := range payload {
			delete(payload, k)
		}
	}()
	strVal := func(m map[string]any, key string) string {
		if m == nil {
			return ""
		}
		v, _ := m[key].(string)
		return strings.TrimSpace(v)
	}
	switch ev.TargetKind {
	case "git_account":
		if gitStore == nil {
			return errors.New("agent: git host store unavailable")
		}
		token := strVal(payload, "token")
		if len(token) < 8 {
			return errors.New("agent: sealed git token is missing or too short")
		}
		if replaceID := strVal(ev.TargetMeta, "account_id"); replaceID != "" {
			_, err := gitStore.RotateToken(replaceID, token)
			if err != nil {
				return err
			}
			_, _ = gitStore.Verify(ctx, replaceID)
			return nil
		}
		prov := GitProvider(strings.ToLower(strVal(ev.TargetMeta, "provider")))
		host := strVal(ev.TargetMeta, "host")
		label := strVal(ev.TargetMeta, "label")
		isDefault, _ := ev.TargetMeta["is_default"].(bool)
		var allowlist []string
		if rawList, ok := ev.TargetMeta["repo_allowlist"].([]any); ok {
			for _, item := range rawList {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					allowlist = append(allowlist, strings.TrimSpace(s))
				}
			}
		}
		sum, err := gitStore.Add(AddGitAccountInput{
			Provider:      prov,
			Host:          host,
			Label:         label,
			Token:         token,
			RepoAllowlist: allowlist,
			IsDefault:     isDefault,
		})
		if err != nil {
			return err
		}
		_, _ = gitStore.Verify(ctx, sum.ID)
		return nil
	case "ssh_key":
		if rrStore == nil {
			return errors.New("agent: remote runner store unavailable")
		}
		privPEM := strVal(payload, "private_key_pem")
		passphrase := strVal(payload, "passphrase")
		if targetID := strVal(ev.TargetMeta, "target_id"); targetID != "" {
			in := remoterun.UpdateSSHTargetInput{PrivateKeyPEM: &privPEM}
			if passphrase != "" {
				in.Passphrase = &passphrase
			}
			_, err := rrStore.UpdateSSHTarget(ctx, targetID, in)
			return err
		}
		port := 22
		if p, ok := ev.TargetMeta["port"].(float64); ok && p >= 1 && p <= 65535 {
			port = int(p)
		}
		isDefault, _ := ev.TargetMeta["is_default"].(bool)
		_, err := rrStore.AddSSHTarget(ctx, remoterun.AddSSHTargetInput{
			Name:          strVal(ev.TargetMeta, "name"),
			Host:          strVal(ev.TargetMeta, "host"),
			Port:          port,
			User:          strVal(ev.TargetMeta, "user"),
			OS:            strVal(ev.TargetMeta, "os"),
			WorkRoot:      strVal(ev.TargetMeta, "work_root"),
			PrivateKeyPEM: privPEM,
			Passphrase:    passphrase,
			IsDefault:     isDefault,
		})
		return err
	case "colab_adc":
		if rrStore == nil {
			return errors.New("agent: remote runner store unavailable")
		}
		creds := strVal(payload, "credentials_json")
		if accID := strVal(ev.TargetMeta, "account_id"); accID != "" {
			_, err := rrStore.UpdateColabAccount(accID, remoterun.UpdateColabAccountInput{CredentialsJSON: &creds})
			return err
		}
		isDefault, _ := ev.TargetMeta["is_default"].(bool)
		_, err := rrStore.AddColabAccount(remoterun.AddColabAccountInput{
			Alias:           strVal(ev.TargetMeta, "alias"),
			AuthMode:        strVal(ev.TargetMeta, "auth_mode"),
			CredentialsJSON: creds,
			IsDefault:       isDefault,
		})
		return err
	default:
		return fmt.Errorf("agent: unsupported sealed secret target_kind %q", ev.TargetKind)
	}
}
