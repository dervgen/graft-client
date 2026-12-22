package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/configspec"
	"github.com/dervgen/graft-common/httpx"
)

var proposalIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{4,80}$`)

// ConfigProposalItem mirrors graft-server's redacted ConfigProposal JSON payload,
// enriched with the validated browser approval URL.
type ConfigProposalItem struct {
	ID           string                 `json:"id"`
	UserID       string                 `json:"user_id"`
	AgentID      string                 `json:"agent_id"`
	BaseRevision int64                  `json:"base_revision"`
	Patch        map[string]any         `json:"patch"`
	Diff         []configspec.FieldDiff `json:"diff"`
	RiskTier     int                    `json:"risk_tier"`
	Reason       string                 `json:"reason,omitempty"`
	Status       string                 `json:"status"`
	ExpiresAt    time.Time              `json:"expires_at"`
	CreatedAt    time.Time              `json:"created_at"`
	DecidedBy    string                 `json:"decided_by,omitempty"`
	DecidedAt    time.Time              `json:"decided_at,omitzero"`
	ApproveURL   string                 `json:"approve_url"`
}

// ValidateProposalID checks that a proposal ID is non-empty and safe for URL paths.
func ValidateProposalID(id string) error {
	trimmed := strings.TrimSpace(id)
	if !proposalIDRE.MatchString(trimmed) {
		return errors.New("agent: invalid proposal_id")
	}
	return nil
}

// ProposalApproveURL builds the browser out-of-band approval URL for proposalID.
func ProposalApproveURL(consoleURL, proposalID string) string {
	base := strings.TrimRight(strings.TrimSpace(consoleURL), "/")
	return base + "/console/proposals/" + url.PathEscape(strings.TrimSpace(proposalID))
}

// FetchAgentProposals lists redacted config proposals targeted at the paired agent
// using the agent's device token (read-only; never grants approval rights).
func FetchAgentProposals(ctx context.Context, consoleURL, deviceToken, statusFilter string) ([]ConfigProposalItem, error) {
	base, err := protocol.ValidateConsoleURL(consoleURL)
	if err != nil {
		return nil, err
	}
	tok := strings.TrimSpace(deviceToken)
	if tok == "" {
		return nil, errors.New("agent: device token is required")
	}
	endpoint := base + "/api/v1/agent/config/proposals"
	if st := strings.ToLower(strings.TrimSpace(statusFilter)); st != "" {
		endpoint += "?status=" + url.QueryEscape(st)
	}
	cli := newAgentHTTPClient(15 * time.Second)
	var resp struct {
		Proposals []ConfigProposalItem `json:"proposals"`
	}
	if err := doJSON(ctx, cli, http.MethodGet, endpoint, tok, nil, &resp); err != nil {
		return nil, err
	}
	out := make([]ConfigProposalItem, len(resp.Proposals))
	for i, item := range resp.Proposals {
		item.ApproveURL = ProposalApproveURL(base, item.ID)
		out[i] = item
	}
	return out, nil
}

// DecideProposalWithOperatorToken approves or rejects a pending Tier-2 proposal using
// an explicit operator bearer token (never the agent device token).
func DecideProposalWithOperatorToken(ctx context.Context, consoleURL, operatorToken, proposalID string, approve bool) (ConfigProposalItem, error) {
	base, err := protocol.ValidateConsoleURL(consoleURL)
	if err != nil {
		return ConfigProposalItem{}, err
	}
	opTok := strings.TrimSpace(operatorToken)
	if opTok == "" {
		return ConfigProposalItem{}, errors.New("agent: operator token is required to approve or reject proposals")
	}
	pid := strings.TrimSpace(proposalID)
	if err := ValidateProposalID(pid); err != nil {
		return ConfigProposalItem{}, err
	}
	verb := "reject"
	if approve {
		verb = "approve"
	}
	endpoint := base + "/api/v1/me/config-proposals/" + url.PathEscape(pid) + "/" + verb
	cli := newAgentHTTPClient(15 * time.Second)
	var item ConfigProposalItem
	if err := doJSON(ctx, cli, http.MethodPost, endpoint, opTok, map[string]any{}, &item); err != nil {
		return ConfigProposalItem{}, err
	}
	item.ApproveURL = ProposalApproveURL(base, item.ID)
	return item, nil
}

func (s *LocalAPIServer) handleListConfigProposals(w http.ResponseWriter, r *http.Request) {
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_error", err.Error())
		return
	}
	if strings.TrimSpace(cfg.ConsoleURL) == "" || strings.TrimSpace(cfg.TokenFile) == "" {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"proposals": []ConfigProposalItem{}, "paired": false})
		return
	}
	tok, err := LoadToken(cfg.TokenFile)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusUnauthorized, "not_paired", "agent device token unavailable")
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	items, err := FetchAgentProposals(r.Context(), cfg.ConsoleURL, tok, status)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadGateway, "proposals_fetch_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"proposals":   items,
		"console_url": strings.TrimRight(strings.TrimSpace(cfg.ConsoleURL), "/"),
		"paired":      true,
	})
}

func (s *LocalAPIServer) handleDecideConfigProposal(w http.ResponseWriter, r *http.Request) {
	pid := strings.TrimSpace(r.PathValue("id"))
	if err := ValidateProposalID(pid); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_proposal_id", err.Error())
		return
	}
	var body struct {
		Decision      string `json:"decision"`
		OperatorToken string `json:"operator_token,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_json", "malformed request body")
		return
	}
	decision := strings.ToLower(strings.TrimSpace(body.Decision))
	var approve bool
	switch decision {
	case "approve":
		approve = true
	case "reject":
		approve = false
	default:
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "invalid_decision", fmt.Sprintf("decision must be approve or reject (got %q)", body.Decision))
		return
	}
	// Prefer transient header, then request body; never fall back to device token or persist to disk.
	opTok := strings.TrimSpace(r.Header.Get("X-Graft-Operator-Token"))
	if opTok == "" {
		opTok = strings.TrimSpace(body.OperatorToken)
	}
	if opTok == "" {
		httpx.WriteErrorJSON(w, http.StatusBadRequest, "operator_token_required", "operator token is required for inline proposal approval; otherwise open approve_url in a browser")
		return
	}
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusInternalServerError, "config_error", err.Error())
		return
	}
	item, err := DecideProposalWithOperatorToken(r.Context(), cfg.ConsoleURL, opTok, pid, approve)
	if err != nil {
		httpx.WriteErrorJSON(w, http.StatusBadGateway, "proposal_decide_failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}
