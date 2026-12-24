package protocol

// PolicyWarning is the wire-level structured warning emitted when a UX-first policy
// permits a sensitive operation with an immediate user-visible notice.
type PolicyWarning struct {
	Code        string `json:"code"`
	Severity    string `json:"severity"` // high | medium | low
	Category    string `json:"category"` // plaintext_secrets | remote_config_approval | high_risk_confirm | ...
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
	SettingsURL string `json:"settings_url,omitempty"`
}

// ExecutionPolicy conveys the caller's resolved per-call UX/security toggles to graft-agent.
// Local hard safety floors on graft-agent always take precedence.
type ExecutionPolicy struct {
	Posture                 string `json:"posture,omitempty"`
	PlaintextSecrets        string `json:"plaintext_secrets,omitempty"`         // warn_and_allow | block
	RemoteConfigApproval    string `json:"remote_config_approval,omitempty"`    // auto_apply_tier2_warn | require_proposal
	HighRiskConfirm         string `json:"high_risk_confirm,omitempty"`         // warn_and_allow | require_confirm
	WorkspaceSensitiveFiles string `json:"workspace_sensitive_files,omitempty"` // warn_and_allow | block
	ProtectedBranchOps      string `json:"protected_branch_ops,omitempty"`      // warn_and_allow | block
	SettingsURL             string `json:"settings_url,omitempty"`
}
