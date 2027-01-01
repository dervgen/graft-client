package tools

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

var (
	validActionIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,47}$`)
	validActionCats = map[string]bool{
		"deploy":  true,
		"release": true,
		"test":    true,
		"build":   true,
		"ops":     true,
		"cloud":   true,
		"diag":    true,
	}
)

// ActionParamSpec describes one strongly typed parameter for a host extension or repo playbook.
type ActionParamSpec struct {
	Min           *int              `json:"min,omitempty"`
	Max           *int              `json:"max,omitempty"`
	Default       any               `json:"default,omitempty"`
	TierOverrides map[string]string `json:"tier_overrides,omitempty"`
	Name          string            `json:"name"`
	Type          string            `json:"type"`
	Pattern       string            `json:"pattern,omitempty"`
	Flag          string            `json:"flag,omitempty"`
	FlagTrue      string            `json:"flag_true,omitempty"`
	FlagFalse     string            `json:"flag_false,omitempty"`
	Values        []string          `json:"values,omitempty"`
	Required      bool              `json:"required,omitempty"`
}

// ActionExtensionSpec represents one validated host-installed local extension manifest.
type ActionExtensionSpec struct {
	SecretEnv      map[string]string `json:"secret_env,omitempty"`
	ID             string            `json:"id"`
	DisplayName    string            `json:"display_name,omitempty"`
	Category       string            `json:"category"`
	Description    string            `json:"description,omitempty"`
	RiskTier       string            `json:"risk_tier"`
	Network        string            `json:"network,omitempty"`
	Command        string            `json:"command"`
	FixedArgs      []string          `json:"fixed_args,omitempty"`
	ConfirmFlag    string            `json:"confirm_flag,omitempty"`
	Params         []ActionParamSpec `json:"params,omitempty"`
	AllowedEnvKeys []string          `json:"allowed_env_keys,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	DefaultDryRun  bool              `json:"default_dry_run,omitempty"`
	Destructive    bool              `json:"destructive,omitempty"`
}

// ActionTrustPin represents a host-signed SHA-256 trust pin for a repository playbook script.
type ActionTrustPin struct {
	ArgsSchema         map[string]RepoPlaybookArgSchema `json:"args_schema,omitempty"`
	ParamTierOverrides map[string]map[string]string     `json:"param_tier_overrides,omitempty"`
	SecretEnv          map[string]string                `json:"secret_env,omitempty"`
	RepoKey            string                           `json:"repo_key,omitempty"`
	WorkspaceRoot      string                           `json:"workspace_root"`
	ActionID           string                           `json:"action_id"`
	Category           string                           `json:"category,omitempty"`
	ScriptRelPath      string                           `json:"script_relpath"`
	Interpreter        string                           `json:"interpreter,omitempty"`
	SHA256             string                           `json:"sha256"`
	ArgsSchemaSHA256   string                           `json:"args_schema_sha256,omitempty"`
	RiskTier           string                           `json:"risk_tier"`
	Network            string                           `json:"network,omitempty"`
	PinnedAt           string                           `json:"pinned_at,omitempty"`
	PinnedBy           string                           `json:"pinned_by,omitempty"`
	AllowedEnvKeys     []string                         `json:"allowed_env_keys,omitempty"`
	DefaultDryRun      bool                             `json:"default_dry_run,omitempty"`
	Destructive        bool                             `json:"destructive,omitempty"`
}

// CanonicalArgsSchemaSHA256 computes a deterministic SHA-256 hex digest over a repository
// playbook's args_schema so any post-pin drift (flags, patterns, enum values, or tier_overrides)
// fails closed with E_ACTION_HASH_MISMATCH.
func CanonicalArgsSchemaSHA256(schema map[string]RepoPlaybookArgSchema) string {
	type canonicalArg struct {
		Min           *int              `json:"min,omitempty"`
		Max           *int              `json:"max,omitempty"`
		TierOverrides map[string]string `json:"tier_overrides,omitempty"`
		Type          string            `json:"type"`
		Flag          string            `json:"flag,omitempty"`
		FlagTrue      string            `json:"flag_true,omitempty"`
		FlagFalse     string            `json:"flag_false,omitempty"`
		Pattern       string            `json:"pattern,omitempty"`
		Values        []string          `json:"values,omitempty"`
		Required      bool              `json:"required,omitempty"`
	}
	canonical := make(map[string]canonicalArg, len(schema))
	for k, v := range schema {
		var vals []string
		if len(v.Values) > 0 {
			vals = append([]string(nil), v.Values...)
		}
		var ov map[string]string
		if len(v.TierOverrides) > 0 {
			ov = make(map[string]string, len(v.TierOverrides))
			for ok, ot := range v.TierOverrides {
				ov[ok] = protocol.NormalizeActionRiskTier(ot)
			}
		}
		canonical[k] = canonicalArg{
			Type:          strings.ToLower(strings.TrimSpace(v.Type)),
			Flag:          strings.TrimSpace(v.Flag),
			FlagTrue:      strings.TrimSpace(v.FlagTrue),
			FlagFalse:     strings.TrimSpace(v.FlagFalse),
			Pattern:       v.Pattern,
			Values:        vals,
			Min:           v.Min,
			Max:           v.Max,
			Required:      v.Required,
			TierOverrides: ov,
		}
	}
	// encoding/json sorts map keys lexicographically, producing a canonical byte stream.
	raw, _ := json.Marshal(canonical)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ExtractParamTierOverrides extracts normalized parameter-level risk tier overrides from args_schema.
func ExtractParamTierOverrides(schema map[string]RepoPlaybookArgSchema) map[string]map[string]string {
	if len(schema) == 0 {
		return nil
	}
	var out map[string]map[string]string
	keys := make([]string, 0, len(schema))
	for k := range schema {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		arg := schema[k]
		if len(arg.TierOverrides) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string]map[string]string)
		}
		m := make(map[string]string, len(arg.TierOverrides))
		for val, tier := range arg.TierOverrides {
			m[val] = protocol.NormalizeActionRiskTier(tier)
		}
		out[k] = m
	}
	return out
}

// CloneRepoPlaybookArgsSchema returns a deep copy of a playbook's args_schema.
func CloneRepoPlaybookArgsSchema(in map[string]RepoPlaybookArgSchema) map[string]RepoPlaybookArgSchema {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]RepoPlaybookArgSchema, len(in))
	for k, v := range in {
		cp := v
		if v.Min != nil {
			m := *v.Min
			cp.Min = &m
		}
		if v.Max != nil {
			m := *v.Max
			cp.Max = &m
		}
		if len(v.Values) > 0 {
			cp.Values = slices.Clone(v.Values)
		}
		if len(v.TierOverrides) > 0 {
			cp.TierOverrides = make(map[string]string, len(v.TierOverrides))
			for ok, ov := range v.TierOverrides {
				cp.TierOverrides[ok] = ov
			}
		}
		out[k] = cp
	}
	return out
}

// ActionRiskTierRank returns the monotonic ordinal rank of a normalized risk tier (A=1, B=2, C=3).
func ActionRiskTierRank(tier string) int {
	switch protocol.NormalizeActionRiskTier(tier) {
	case "A":
		return 1
	case "B":
		return 2
	default:
		return 3
	}
}

// MaxActionRiskTier returns the higher (more restrictive) of two risk tiers.
func MaxActionRiskTier(a, b string) string {
	na := protocol.NormalizeActionRiskTier(a)
	nb := protocol.NormalizeActionRiskTier(b)
	if ActionRiskTierRank(nb) > ActionRiskTierRank(na) {
		return nb
	}
	return na
}

// MergeParamTierOverridesMonotonic returns the monotonic union of a and b, taking the maximum
// tier for any overlapping parameter value and clamping all entries to at least baseTier.
func MergeParamTierOverridesMonotonic(baseTier string, a, b map[string]map[string]string) map[string]map[string]string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	base := protocol.NormalizeActionRiskTier(baseTier)
	out := make(map[string]map[string]string)
	apply := func(src map[string]map[string]string) {
		for pk, vm := range src {
			if len(vm) == 0 {
				continue
			}
			dst, ok := out[pk]
			if !ok {
				dst = make(map[string]string, len(vm))
				out[pk] = dst
			}
			for pv, tier := range vm {
				clamped := MaxActionRiskTier(base, tier)
				if prev, exists := dst[pv]; exists {
					dst[pv] = MaxActionRiskTier(prev, clamped)
				} else {
					dst[pv] = clamped
				}
			}
		}
	}
	apply(a)
	apply(b)
	if len(out) == 0 {
		return nil
	}
	return out
}

// ActionAuditEvent carries redacted action execution metadata for local SQLite audit logging.
type ActionAuditEvent struct {
	ActionID      string
	WorkspaceID   string
	EffectiveTier string
	SHA256        string
	Status        string
	OutputPreview string
	ArgvPreview   string
	ExitCode      int
	DurationMS    int64
	DryRun        bool
}

// ActionProvider bridges host extensions, SHA-256 trust pins, cloud readiness, and SQLite audit
// from internal/agent into internal/tools without creating circular imports.
type ActionProvider interface {
	ListHostExtensions() []ActionExtensionSpec
	LookupTrustPin(wsRoot, repoKey, actionID string) (ActionTrustPin, bool)
	CloudReadiness(ctx context.Context) map[string]any
	RecordActionAudit(ev ActionAuditEvent)
}

// LoadRepoPlaybooks loads validated repository playbooks directly from the merged
// `.agents/graft.json` Schema v2 RepoContract SSOT (RFC-0030 §3).
func LoadRepoPlaybooks(wsRoot string) ([]RepoPlaybook, bool) {
	contract, ok := LoadRepoContract(wsRoot)
	if !ok || contract == nil || len(contract.Playbooks) == 0 {
		return nil, false
	}
	return contract.Playbooks, true
}

func playbookArgsToParamSpecs(schema map[string]RepoPlaybookArgSchema) map[string]ActionParamSpec {
	if len(schema) == 0 {
		return nil
	}
	out := make(map[string]ActionParamSpec, len(schema))
	for name, arg := range schema {
		out[name] = ActionParamSpec{
			Name:          name,
			Type:          arg.Type,
			Flag:          arg.Flag,
			FlagTrue:      arg.FlagTrue,
			FlagFalse:     arg.FlagFalse,
			Pattern:       arg.Pattern,
			Values:        arg.Values,
			Min:           arg.Min,
			Max:           arg.Max,
			Required:      arg.Required,
			TierOverrides: arg.TierOverrides,
		}
	}
	return out
}

// ComputeWorkspaceScriptSHA256 reads relPath inside wsRoot via os.OpenRoot + CheckNoSymlinkPrefix + OpenReadInRoot
// and returns its SHA-256 hex digest and raw bytes (bounded to 1 MiB).
func ComputeWorkspaceScriptSHA256(wsRoot, relPath string) (shaHex string, data []byte, err error) {
	rel, err := workspace.ValidateRelPath(relPath, false)
	if err != nil || rel == "." {
		return "", nil, fmt.Errorf("invalid script relative path %q: %w", relPath, err)
	}
	if workspace.IsGitInternal(rel) || workspace.IsSensitivePath(rel) {
		return "", nil, fmt.Errorf("script path %q targets a protected or sensitive path", rel)
	}
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return "", nil, fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = root.Close() }()

	if symErr := workspace.CheckNoSymlinkPrefix(root, rel); symErr != nil {
		return "", nil, fmt.Errorf("script path %q rejected (symlink): %w", rel, symErr)
	}
	info, err := root.Lstat(rel)
	if err != nil {
		return "", nil, fmt.Errorf("stat script %q: %w", rel, err)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("script %q is not a regular file", rel)
	}
	if info.Size() <= 0 || info.Size() > maxActionScriptBytes {
		return "", nil, fmt.Errorf("script %q size %d out of bounds (1..%d bytes)", rel, info.Size(), maxActionScriptBytes)
	}
	f, err := workspace.OpenReadInRoot(root, rel)
	if err != nil {
		return "", nil, fmt.Errorf("open script %q nofollow: %w", rel, err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxActionScriptBytes+1))
	if err != nil {
		return "", nil, fmt.Errorf("read script %q: %w", rel, err)
	}
	if len(raw) == 0 || len(raw) > maxActionScriptBytes {
		return "", nil, fmt.Errorf("script %q size %d out of bounds", rel, len(raw))
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), raw, nil
}

// BuildExtensionDescriptor produces a sanitized protocol.ActionDescriptor for a host extension.
func BuildExtensionDescriptor(ext ActionExtensionSpec, qualifiedID string) protocol.ActionDescriptor {
	overrides := make(map[string]map[string]string)
	for _, p := range ext.Params {
		if len(p.TierOverrides) > 0 {
			m := make(map[string]string, len(p.TierOverrides))
			for k, v := range p.TierOverrides {
				m[k] = protocol.NormalizeActionRiskTier(v)
			}
			overrides[p.Name] = m
		}
	}
	id := qualifiedID
	if id == "" {
		id = "host:" + ext.ID
	}
	return protocol.ActionDescriptor{
		ActionID:           id,
		Category:           ext.Category,
		BaseTier:           protocol.NormalizeActionRiskTier(ext.RiskTier),
		Source:             "host_extension",
		Destructive:        ext.Destructive,
		DefaultDryRun:      ext.DefaultDryRun,
		ParamTierOverrides: overrides,
	}
}

func (e *Executor) execListActions(ctx context.Context, args map[string]any) CallResult {
	wsID := strings.TrimSpace(optionalString(args, "workspace_id", ""))
	catFilter := strings.ToLower(strings.TrimSpace(optionalString(args, "category", "")))
	if catFilter != "" && !validActionCats[catFilter] {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid category %q", catFilter)
	}
	includeUntrusted := optionalBool(args, "include_untrusted", true)

	var (
		ws      workspace.Workspace
		hasWS   bool
		repoPBs []RepoPlaybook
	)
	if wsID != "" {
		var err error
		ws, _, err = e.resolveWorkspaceByID(ctx, wsID, args)
		if err != nil {
			return errorResultWithCode(classifyWorkspaceLookupError(err), "%s", err.Error())
		}
		hasWS = true
		repoPBs, _ = LoadRepoPlaybooks(ws.Root)
	}

	cfgSnap := e.cfgSnapshot()
	var hostExts []ActionExtensionSpec
	if cfgSnap.Actions != nil {
		hostExts = cfgSnap.Actions.ListHostExtensions()
	}

	hostIDs := make(map[string]bool, len(hostExts))
	hostByID := make(map[string]ActionExtensionSpec, len(hostExts))
	for _, ext := range hostExts {
		hostIDs[ext.ID] = true
		hostByID[ext.ID] = ext
	}
	repoIDs := make(map[string]bool, len(repoPBs))
	for _, pb := range repoPBs {
		// Same-ID host_extension playbooks resolve unambiguously to the installed host extension.
		if pb.Execution.Kind == "host_extension" && strings.EqualFold(pb.ID, pb.Execution.ExtensionID) && hostIDs[pb.ID] {
			continue
		}
		repoIDs[pb.ID] = true
	}

	items := make([]map[string]any, 0, len(hostExts)+len(repoPBs))

	for _, ext := range hostExts {
		if catFilter != "" && ext.Category != catFilter {
			continue
		}
		actionID := ext.ID
		if repoIDs[ext.ID] {
			actionID = "host:" + ext.ID
		}
		desc := BuildExtensionDescriptor(ext, actionID)
		schema := make(map[string]ActionParamSpec, len(ext.Params))
		for _, p := range ext.Params {
			schema[p.Name] = p
		}
		items = append(items, map[string]any{
			"action_id":       actionID,
			"id":              ext.ID,
			"display_name":    ext.DisplayName,
			"source":          "host_extension",
			"kind":            "host_extension",
			"category":        ext.Category,
			"summary":         ext.Description,
			"trusted":         true,
			"trust_status":    "trusted",
			"effective_tier":  desc.BaseTier,
			"default_dry_run": ext.DefaultDryRun,
			"network":         normalizedActionNetwork(ext.Network),
			"args_schema":     schema,
		})
	}

	for _, pb := range repoPBs {
		if catFilter != "" && pb.Category != catFilter {
			continue
		}
		if pb.Execution.Kind == "host_extension" && strings.EqualFold(pb.ID, pb.Execution.ExtensionID) && hostIDs[pb.ID] {
			continue
		}
		actionID := pb.ID
		if hostIDs[pb.ID] {
			actionID = "repo:" + pb.ID
		}
		item := map[string]any{
			"action_id":        actionID,
			"id":               pb.ID,
			"source":           "repo_playbook",
			"kind":             pb.Execution.Kind,
			"category":         pb.Category,
			"summary":          pb.Summary,
			"untrusted_source": true,
		}
		if pb.Doc != "" {
			item["doc"] = pb.Doc
		}
		if len(pb.RequiredPlugins) > 0 {
			item["required_plugins"] = pb.RequiredPlugins
		}
		if len(pb.Execution.ArgsSchema) > 0 {
			item["args_schema"] = pb.Execution.ArgsSchema
		}

		switch pb.Execution.Kind {
		case "orchestrated":
			item["trusted"] = true
			item["trust_status"] = "orchestrated"
			item["uses"] = pb.Execution.Uses
			item["effective_tier"] = "A"
		case "host_extension":
			item["extension_id"] = pb.Execution.ExtensionID
			if refExt, ok := hostByID[pb.Execution.ExtensionID]; ok {
				refDesc := BuildExtensionDescriptor(refExt, "host:"+refExt.ID)
				item["trusted"] = true
				item["trust_status"] = "trusted"
				item["effective_tier"] = refDesc.BaseTier
				item["default_dry_run"] = refExt.DefaultDryRun
			} else {
				if !includeUntrusted {
					continue
				}
				item["trusted"] = false
				item["trust_status"] = "missing_host_extension"
				item["effective_tier"] = "C"
				item["default_dry_run"] = true
			}
		case "repo_script":
			trusted := false
			trustStatus := "untrusted"
			effTier := "B"
			defaultDryRun := true
			trustHint := fmt.Sprintf("Run locally: graft-agent action trust %s %s", ws.ID, pb.ID)
			if cfgSnap.Actions != nil {
				if pin, ok := cfgSnap.Actions.LookupTrustPin(ws.Root, ws.Repo, pb.ID); ok {
					effTier = protocol.NormalizeActionRiskTier(pin.RiskTier)
					defaultDryRun = pin.DefaultDryRun
					schemaOK := true
					if wantSchema := strings.ToLower(strings.TrimSpace(pin.ArgsSchemaSHA256)); wantSchema != "" {
						liveSchema := CanonicalArgsSchemaSHA256(pb.Execution.ArgsSchema)
						schemaOK = len(wantSchema) == 64 && subtle.ConstantTimeCompare([]byte(liveSchema), []byte(wantSchema)) == 1
					} else if len(pin.ArgsSchema) > 0 {
						liveSchema := CanonicalArgsSchemaSHA256(pb.Execution.ArgsSchema)
						pinnedSchema := CanonicalArgsSchemaSHA256(pin.ArgsSchema)
						schemaOK = subtle.ConstantTimeCompare([]byte(liveSchema), []byte(pinnedSchema)) == 1
					}
					if liveSHA, _, shaErr := ComputeWorkspaceScriptSHA256(ws.Root, pin.ScriptRelPath); shaErr == nil && strings.EqualFold(liveSHA, pin.SHA256) && schemaOK {
						trusted = true
						trustStatus = "trusted"
						trustHint = ""
					} else {
						trustStatus = "hash_mismatch"
						if !schemaOK {
							trustHint = fmt.Sprintf("Playbook args_schema changed since trust pin; inspect and re-trust locally: graft-agent action trust %s %s", ws.ID, pb.ID)
						} else {
							trustHint = fmt.Sprintf("Script changed since trust pin; inspect and re-trust locally: graft-agent action trust %s %s", ws.ID, pb.ID)
						}
					}
				}
			}
			if !trusted && !includeUntrusted {
				continue
			}
			item["trusted"] = trusted
			item["trust_status"] = trustStatus
			if trustHint != "" {
				item["trust_hint"] = trustHint
			}
			item["effective_tier"] = effTier
			item["default_dry_run"] = defaultDryRun
			item["supports_dry_run"] = pb.Execution.SupportsDryRun
		}
		items = append(items, item)
	}

	payload := map[string]any{
		"actions": items,
		"count":   len(items),
	}
	if hasWS {
		payload["workspace_id"] = ws.ID
		payload["untrusted_repo_note"] = "Untrusted repo-declared playbooks in " + RepoContractRelPath + " cannot bypass host trust pinning or risk tiers."
	}
	if cfgSnap.Actions != nil {
		if cr := cfgSnap.Actions.CloudReadiness(ctx); len(cr) > 0 {
			payload["cloud_readiness"] = cr
		}
	}
	return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
		Action: "list_actions",
		Engine: "action_registry",
	})
}

func normalizedActionNetwork(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "host":
		return "host"
	default:
		return "offline"
	}
}

func parseQualifiedActionID(raw string) (ns, id string) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if rest, ok := strings.CutPrefix(s, "host:"); ok {
		return "host", rest
	}
	if rest, ok := strings.CutPrefix(s, "repo:"); ok {
		return "repo", rest
	}
	return "", s
}

func cleanBaseFilename(cmd string) string {
	s := strings.TrimSpace(cmd)
	s = strings.ReplaceAll(s, `\`, "/")
	return strings.ToLower(path.Base(s))
}
