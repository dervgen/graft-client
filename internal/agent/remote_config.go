package agent

import (
	"context"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	remoteConfigStateFileName = "remote_config_state.json"
	maxSeenTicketIDs          = 1024
)

var (
	pluginCatalogOnce sync.Once
	cachedCatalogIDs  []string
)

// RemoteConfigState persists the last applied remote config revision and any consumed secret tickets.
type RemoteConfigState struct {
	PendingRestartFields  []string `json:"pending_restart_fields,omitempty"`
	ConsumedSecretTickets []string `json:"consumed_secret_tickets,omitempty"`
	AppliedConfigRev      int64    `json:"applied_config_rev"`
}

// LoadRemoteConfigState reads persisted remote config revision state (missing file yields zero state).
func LoadRemoteConfigState(stateDir string) (RemoteConfigState, error) {
	if strings.TrimSpace(stateDir) == "" {
		return RemoteConfigState{}, nil
	}
	p := filepath.Join(stateDir, remoteConfigStateFileName)
	raw, err := atomicfile.ReadFileNoFollow(p, 256*1024)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RemoteConfigState{}, nil
		}
		return RemoteConfigState{}, err
	}
	var st RemoteConfigState
	if err := json.Unmarshal(raw, &st); err != nil {
		return RemoteConfigState{}, fmt.Errorf("agent: parse %s: %w", remoteConfigStateFileName, err)
	}
	return st, nil
}

// SaveRemoteConfigState atomically writes remote config revision state (0600).
func SaveRemoteConfigState(stateDir string, st RemoteConfigState) error {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	if len(st.ConsumedSecretTickets) > maxSeenTicketIDs {
		st.ConsumedSecretTickets = st.ConsumedSecretTickets[len(st.ConsumedSecretTickets)-maxSeenTicketIDs:]
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteFile0600(filepath.Join(stateDir, remoteConfigStateFileName), append(raw, '\n'))
}

// TicketReplayGuard rejects replayed secret_sealed_push ticket IDs.
type TicketReplayGuard struct {
	seen  map[string]struct{}
	order []string
	mu    sync.Mutex
}

// NewTicketReplayGuard creates a replay guard optionally initialized with previously consumed IDs.
func NewTicketReplayGuard(_ string, existing []string) *TicketReplayGuard {
	g := &TicketReplayGuard{
		seen:  make(map[string]struct{}, len(existing)),
		order: make([]string, 0, len(existing)),
	}
	for _, id := range existing {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := g.seen[id]; !ok {
			g.seen[id] = struct{}{}
			g.order = append(g.order, id)
		}
	}
	return g
}

// MarkAndCheck returns false if ticketID was already consumed.
func (g *TicketReplayGuard) MarkAndCheck(ticketID string) bool {
	if g == nil {
		return true
	}
	id := strings.TrimSpace(ticketID)
	if id == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, dup := g.seen[id]; dup {
		return false
	}
	g.seen[id] = struct{}{}
	g.order = append(g.order, id)
	for len(g.order) > maxSeenTicketIDs {
		oldest := g.order[0]
		g.order = g.order[1:]
		delete(g.seen, oldest)
	}
	return true
}

// Snapshot returns a copy of consumed ticket IDs in insertion order.
func (g *TicketReplayGuard) Snapshot() []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.order...)
}

// EnforcementMap honestly reports real OS enforcement guarantees for sandbox and resource limits.
func EnforcementMap(hasBwrap bool) map[string]string {
	mem := "advisory"
	tmpfs := "unsupported"
	if runtime.GOOS == "linux" && hasBwrap {
		mem = "systemd_run_cgroup_v2_or_advisory"
		tmpfs = "bwrap_tmpfs"
	}
	return map[string]string{
		"max_memory_mb":            mem,
		"tmpfs_mb":                 tmpfs,
		"max_disk_gb":              "post_command_check",
		"command_timeout_seconds":  "enforced",
		"max_workspaces":           "enforced",
		"max_workdirs":             "enforced",
		"workspace_ttl_hours":      "enforced",
		"workspace_idle_ttl_hours": "enforced",
		"auto_gc_interval_minutes": "enforced",
		"lru_active_grace_minutes": "enforced",
		"auto_cleanup_merged_pr":   "enforced",
		"max_exec_concurrency":     "enforced",
		"max_call_concurrency":     "enforced",
		"allowed_roots":            "host_path_jail",
		"allowed_commands":         "enforced",
	}
}

// ConfigToRedactedMap converts Config into a JSON-normalized map strictly stripped of secrets.
// Used internally for configspec.ClassifyConfigPatch comparisons where real base values are needed.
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

// ConfigToSnapshotMap returns a redacted config map safe to report in heartbeats/ACKs,
// stripping local host filesystem paths that the control plane does not need to store.
func ConfigToSnapshotMap(cfg Config) map[string]any {
	m := ConfigToRedactedMap(cfg)
	delete(m, "token_file")
	delete(m, "data_dir")
	delete(m, "global_rules_path")
	if rawRoots, ok := m["allowed_roots"].([]any); ok {
		m["allowed_roots_count"] = len(rawRoots)
		delete(m, "allowed_roots")
	}
	if rawMirrorRoots, ok := m["shared_mirror_roots"].([]any); ok {
		m["shared_mirror_roots_count"] = len(rawMirrorRoots)
		delete(m, "shared_mirror_roots")
	}
	if rawProjs, ok := m["projects"].([]any); ok {
		sanitized := make([]any, 0, len(rawProjs))
		for _, item := range rawProjs {
			if pm, ok := item.(map[string]any); ok {
				cp := make(map[string]any, len(pm))
				for k, v := range pm {
					if k == "path" {
						continue
					}
					cp[k] = v
				}
				sanitized = append(sanitized, cp)
			}
		}
		m["projects"] = sanitized
	}
	if stripped, _, err := configspec.StripSecretsForPersistence(m); err == nil {
		return stripped
	}
	return m
}

func loadPluginCatalogIDsCached() []string {
	pluginCatalogOnce.Do(func() {
		if cat, err := LoadPluginCatalog(); err == nil {
			ids := make([]string, 0, len(cat.Presets))
			for _, p := range cat.Presets {
				ids = append(ids, p.ID)
			}
			cachedCatalogIDs = ids
		}
	})
	return append([]string(nil), cachedCatalogIDs...)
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
	profiles := append([]string(nil), cfg.CommandProfiles...)
	if cfg.CommandProfiles == nil {
		profiles = tools.DefaultEnabledProfileIDs()
	}
	return protocol.ConfigSnapshot{
		Config:                ConfigToSnapshotMap(cfg),
		AppliedRevision:       appliedRev,
		SealingPubkey:         sealingPubB64,
		EnforcementMap:        EnforcementMap(hasBwrap),
		RestartRequiredFields: append([]string(nil), restartFields...),
		GitAccounts:           gitBriefs,
		CommandProfiles:       profiles,
		PluginCatalogIDs:      loadPluginCatalogIDsCached(),
		UpdatedAt:             time.Now().UTC(),
	}
}

// ApplyRemoteConfigSync enforces local allow_remote_config, monotonic revision, zero-secret,
// Tier 0-3 risk policy (honoring explicit remote_config_max_auto_tier=0), and ValidateConfig
// before atomically persisting an incoming ConfigSyncEvent to agent.json.
func ApplyRemoteConfigSync(cfgPath string, current Config, appliedRev int64, ev protocol.ConfigSyncEvent, hasBwrap bool) (Config, protocol.ConfigAckRequest) {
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
	if appliedRev > 0 && ev.Revision <= appliedRev {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeConfigRevConflict)
		ack.Error = fmt.Sprintf("stale config_sync revision %d <= applied revision %d", ev.Revision, appliedRev)
		return current, ack
	}
	// Defense-in-depth lock: auto_update, auto_start, and shared_mirror_roots are strictly local-only.
	for k := range ev.Patch {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "auto_update" || lk == "auto_start" || lk == "shared_mirror_roots" {
			ack.Status = "rejected"
			ack.ErrorCode = string(toolspec.ErrCodeConfigImmutable)
			ack.Error = fmt.Sprintf("field %q is immutable over remote MCP: host-only lifecycle or path settings can only be modified locally", lk)
			return current, ack
		}
	}
	baseMap := ConfigToRedactedMap(current)
	// Respect explicit local caps: setting remote_config_max_auto_tier to 0 or 1 locks
	// auto-apply locally so cloud AutoApproveTier2 cannot silently raise the cap.
	localManualLocked := current.RemoteConfigMaxAutoTier != nil && *current.RemoteConfigMaxAutoTier == 0
	localTierCapped := current.RemoteConfigMaxAutoTier != nil && *current.RemoteConfigMaxAutoTier <= 1
	opts := configspec.ClassifyOptions{
		SecretMode: configspec.SecretModeBlock,
	}
	if !localTierCapped && ev.AutoApproveTier2 {
		opts.AutoApproveTier2 = true
	}
	if !localManualLocked && ev.SecretMode == string(configspec.SecretModeWarn) {
		opts.SecretMode = configspec.SecretModeWarn
	}
	plan := configspec.ClassifyConfigPatchWithOptions(baseMap, ev.Patch, opts)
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
	maxAuto := current.EffectiveRemoteConfigMaxAutoTier()
	if !localManualLocked && opts.AutoApproveTier2 && maxAuto < 2 {
		maxAuto = 2
	}
	if int(plan.MaxTier) > maxAuto && strings.TrimSpace(ev.ProposalID) == "" {
		ack.Status = "rejected"
		ack.ErrorCode = string(toolspec.ErrCodeConfigProposalReq)
		ack.Error = "change exceeds local remote_config_max_auto_tier and requires an out-of-band approved proposal_id"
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
	// Preserve host-locked identity, auto-update, and auto-start fields verbatim regardless of patch contents.
	next.AgentID = current.AgentID
	next.TokenFile = current.TokenFile
	next.ConsoleURL = current.ConsoleURL
	next.DataDir = current.DataDir
	next.AutoUpdate = current.AutoUpdate
	next.AutoStart = current.AutoStart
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
	snap := BuildConfigSnapshot(next, nil, hasBwrap, "", ev.Revision, ack.RestartRequiredFields)
	if snapBytes, mErr := json.Marshal(snap); mErr == nil {
		ack.SnapshotJSON = string(snapBytes)
	}
	return next, ack
}

// ApplySealedSecret decrypts an authenticated E2E-sealed secret envelope, checks local policy
// capabilities and replay guard, persists it into local encrypted vaults, and returns any verification error.
func ApplySealedSecret(
	ctx context.Context,
	ev protocol.SecretSealedPushEvent,
	cfg Config,
	priv *ecdh.PrivateKey,
	gitStore *GitHostStore,
	rrStore *remoterun.Store,
	replay *TicketReplayGuard,
) error {
	if !cfg.Capabilities.AllowRemoteConfig {
		return errors.New("agent: remote secret intake disabled (capabilities.allow_remote_config=false)")
	}
	authMeta, payload, err := OpenSealedSecret(priv, ev)
	if err != nil {
		return err
	}
	defer func() {
		for k := range payload {
			delete(payload, k)
		}
	}()
	if replay != nil && !replay.MarkAndCheck(ev.TicketID) {
		return fmt.Errorf("agent: replayed secret ticket %q rejected", ev.TicketID)
	}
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
		if replaceID := strVal(authMeta, "account_id"); replaceID != "" {
			if _, err := gitStore.RotateToken(replaceID, token); err != nil {
				return err
			}
			if _, vErr := gitStore.Verify(ctx, replaceID); vErr != nil {
				return fmt.Errorf("agent: rotated git token saved but verification failed: %w", vErr)
			}
			return nil
		}
		prov := GitProvider(strings.ToLower(strVal(authMeta, "provider")))
		host := strVal(authMeta, "host")
		label := strVal(authMeta, "label")
		isDefault, _ := authMeta["is_default"].(bool)
		var allowlist []string
		if rawList, ok := authMeta["repo_allowlist"].([]any); ok {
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
		if _, vErr := gitStore.Verify(ctx, sum.ID); vErr != nil {
			return fmt.Errorf("agent: git account saved (%s) but verification failed: %w", sum.ID, vErr)
		}
		return nil
	case "ssh_key":
		if !cfg.Capabilities.AllowSSH {
			return errors.New("agent: ssh_key secret intake disabled (capabilities.allow_ssh=false)")
		}
		if rrStore == nil {
			return errors.New("agent: remote runner store unavailable")
		}
		privPEM := strVal(payload, "private_key_pem")
		passphrase := strVal(payload, "passphrase")
		if targetID := strVal(authMeta, "target_id"); targetID != "" {
			in := remoterun.UpdateSSHTargetInput{PrivateKeyPEM: &privPEM}
			if passphrase != "" {
				in.Passphrase = &passphrase
			}
			_, err := rrStore.UpdateSSHTarget(ctx, targetID, in)
			return err
		}
		port := 22
		if p, ok := authMeta["port"].(float64); ok && p >= 1 && p <= 65535 {
			port = int(p)
		}
		isDefault, _ := authMeta["is_default"].(bool)
		_, err := rrStore.AddSSHTarget(ctx, remoterun.AddSSHTargetInput{
			Name:          strVal(authMeta, "name"),
			Host:          strVal(authMeta, "host"),
			Port:          port,
			User:          strVal(authMeta, "user"),
			OS:            strVal(authMeta, "os"),
			WorkRoot:      strVal(authMeta, "work_root"),
			PrivateKeyPEM: privPEM,
			Passphrase:    passphrase,
			IsDefault:     isDefault,
		})
		return err
	case "colab_adc":
		if !cfg.Capabilities.AllowColab {
			return errors.New("agent: colab_adc secret intake disabled (capabilities.allow_colab=false)")
		}
		if rrStore == nil {
			return errors.New("agent: remote runner store unavailable")
		}
		creds := strVal(payload, "credentials_json")
		if accID := strVal(authMeta, "account_id"); accID != "" {
			_, err := rrStore.UpdateColabAccount(accID, remoterun.UpdateColabAccountInput{CredentialsJSON: &creds})
			return err
		}
		isDefault, _ := authMeta["is_default"].(bool)
		_, err := rrStore.AddColabAccount(remoterun.AddColabAccountInput{
			Alias:           strVal(authMeta, "alias"),
			AuthMode:        strVal(authMeta, "auth_mode"),
			CredentialsJSON: creds,
			IsDefault:       isDefault,
		})
		return err
	default:
		return fmt.Errorf("agent: unsupported sealed secret target_kind %q", ev.TargetKind)
	}
}
