package tools

import (
	"context"
	"path"
	"strings"
	"sync"

	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/toolspec"
)

// ExecutionPolicy controls per-call UX-first vs security-first behavior on graft-agent.
// When absent from context, helpers preserve strict legacy fail-closed behavior.
type ExecutionPolicy struct {
	Posture                 string
	PlaintextSecrets        string // warn_and_allow | block
	RemoteConfigApproval    string // auto_apply_tier2_warn | require_proposal
	HighRiskConfirm         string // warn_and_allow | require_confirm
	WorkspaceSensitiveFiles string // warn_and_allow | block
	ProtectedBranchOps      string // warn_and_allow | block
	SettingsURL             string
}

type (
	execPolicyCtxKey       struct{}
	warningCollectorCtxKey struct{}
)

// WarningCollector gathers non-blocking risk notices emitted during a single tool call.
type WarningCollector struct {
	items []configspec.PolicyWarning
	mu    sync.Mutex
}

// Add appends a structured policy warning.
func (c *WarningCollector) Add(w configspec.PolicyWarning) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.items = append(c.items, w)
	c.mu.Unlock()
}

// Snapshot returns a copy of all recorded warnings.
func (c *WarningCollector) Snapshot() []configspec.PolicyWarning {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) == 0 {
		return nil
	}
	out := make([]configspec.PolicyWarning, len(c.items))
	copy(out, c.items)
	return out
}

// WithExecutionPolicy attaches an ExecutionPolicy and fresh WarningCollector to ctx.
func WithExecutionPolicy(ctx context.Context, pol *ExecutionPolicy) (context.Context, *WarningCollector) {
	col := &WarningCollector{}
	if pol != nil {
		ctx = context.WithValue(ctx, execPolicyCtxKey{}, pol)
	}
	ctx = context.WithValue(ctx, warningCollectorCtxKey{}, col)
	return ctx, col
}

// ExecutionPolicyFromContext returns the active per-call policy, if any.
func ExecutionPolicyFromContext(ctx context.Context) *ExecutionPolicy {
	if ctx == nil {
		return nil
	}
	pol, _ := ctx.Value(execPolicyCtxKey{}).(*ExecutionPolicy)
	return pol
}

// RecordPolicyWarning appends a warning to the request-scoped collector in ctx.
func RecordPolicyWarning(ctx context.Context, w configspec.PolicyWarning) {
	if ctx == nil {
		return
	}
	if pol := ExecutionPolicyFromContext(ctx); pol != nil && w.SettingsURL == "" {
		w.SettingsURL = pol.SettingsURL
	}
	if col, ok := ctx.Value(warningCollectorCtxKey{}).(*WarningCollector); ok && col != nil {
		col.Add(w)
	}
}

// RequireConfirmOrWarn returns true when the caller must fail closed with E_CONFIRM_REQUIRED.
// Under UX-first high_risk_confirm=warn_and_allow, it emits W_CONFIRM_SKIPPED and returns false.
func RequireConfirmOrWarn(ctx context.Context, msg string) bool {
	pol := ExecutionPolicyFromContext(ctx)
	if pol == nil || pol.HighRiskConfirm != "warn_and_allow" {
		return true
	}
	RecordPolicyWarning(ctx, configspec.PolicyWarning{
		Code:        toolspec.WarnConfirmSkipped,
		Severity:    "medium",
		Category:    "high_risk_confirm",
		Message:     msg + " (executed without confirm=true under UX-first posture).",
		Remediation: "Switch high_risk_confirm or posture to security_first in Console personal settings to require confirm=true.",
	})
	return false
}

// AllowPlaintextOrBlock reports whether plaintext credentials (e.g. URL userinfo) are allowed with warnings.
func AllowPlaintextOrBlock(ctx context.Context) bool {
	pol := ExecutionPolicyFromContext(ctx)
	return pol != nil && pol.PlaintextSecrets == "warn_and_allow"
}

var immutableAgentSecretNames = map[string]bool{
	"agent.token":        true,
	"sealing.key":        true,
	"git-hosts.enc":      true,
	"git-hosts.key":      true,
	"console-cookie.key": true,
	"master.key":         true,
	".master.key":        true,
	"remote-runners.enc": true,
}

func isImmutableAgentSecretPath(target string) bool {
	norm := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(target)), "\\", "/")
	if norm == "" {
		return false
	}
	base := path.Base(norm)
	if immutableAgentSecretNames[base] || strings.HasPrefix(base, "auth-keys") {
		return true
	}
	for _, seg := range strings.Split(norm, "/") {
		if immutableAgentSecretNames[seg] || strings.HasPrefix(seg, "auth-keys") || seg == "plugin-oauth" {
			return true
		}
	}
	return false
}

// AllowSensitivePathOrWarn returns true when a workspace-scoped sensitive file may be accessed with a warning.
// graft-agent's own credential files remain permanently blocked even under UX-first posture.
func AllowSensitivePathOrWarn(ctx context.Context, target string) bool {
	if isImmutableAgentSecretPath(target) {
		return false
	}
	pol := ExecutionPolicyFromContext(ctx)
	if pol == nil || pol.WorkspaceSensitiveFiles != "warn_and_allow" {
		return false
	}
	RecordPolicyWarning(ctx, configspec.PolicyWarning{
		Code:        toolspec.WarnSensitivePathAccessed,
		Severity:    "high",
		Category:    "workspace_sensitive_files",
		Message:     "Accessed workspace sensitive path " + target + " under UX-first posture.",
		Remediation: "Avoid committing secrets; switch workspace_sensitive_files to security_first in Console personal settings to block.",
	})
	return true
}

// AllowProtectedBranchOrWarn returns true when a protected branch operation may proceed with a warning.
func AllowProtectedBranchOrWarn(ctx context.Context, branch string) bool {
	pol := ExecutionPolicyFromContext(ctx)
	if pol == nil || pol.ProtectedBranchOps != "warn_and_allow" {
		return false
	}
	RecordPolicyWarning(ctx, configspec.PolicyWarning{
		Code:        toolspec.WarnProtectedBranchOp,
		Severity:    "high",
		Category:    "protected_branch_ops",
		Message:     "Performed direct operation on protected branch " + branch + " under UX-first posture.",
		Remediation: "Switch protected_branch_ops to security_first in Console personal settings to restore branch protection.",
	})
	return true
}
