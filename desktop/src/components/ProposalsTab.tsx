import { useState } from "react";
import type React from "react";
import type { ConfigProposal } from "../env";
import { IconArrowRight, IconCheck, IconRefresh, IconShield, IconX } from "../icons";
import { formatJSONPreview, formatTS, statusTone } from "../types";

export interface ProposalsTabProps {
  proposals: ConfigProposal[];
  paired: boolean;
  showAll: boolean;
  loading: boolean;
  busyId: string | null;
  error: string;
  onToggleShowAll: (next: boolean) => void;
  onRefresh: () => void;
  onOpenBrowser: (url: string) => void;
  onDecideInline: (id: string, decision: "approve" | "reject", operatorToken: string) => Promise<void>;
}

function formatDiffValue(val: unknown): string {
  if (val === undefined) return "—";
  try {
    return formatJSONPreview(JSON.stringify(val));
  } catch {
    return String(val);
  }
}

export function ProposalsTab({
  proposals,
  paired,
  showAll,
  loading,
  busyId,
  error,
  onToggleShowAll,
  onRefresh,
  onOpenBrowser,
  onDecideInline,
}: ProposalsTabProps): React.JSX.Element {
  const [expandedInlineId, setExpandedInlineId] = useState<string | null>(null);
  const [operatorToken, setOperatorToken] = useState("");
  const [inlineError, setInlineError] = useState("");

  async function submitDecision(id: string, decision: "approve" | "reject"): Promise<void> {
    const tok = operatorToken.trim();
    if (!tok) {
      setInlineError("Enter a transient operator bearer token, or click Open Approval Page.");
      return;
    }
    setInlineError("");
    try {
      await onDecideInline(id, decision, tok);
      setOperatorToken("");
      setExpandedInlineId(null);
    } catch (err) {
      setInlineError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <section className="stack" aria-label="Remote config proposals">
      <div className="card">
        <div className="card-header">
          <div className="card-header-copy">
            <h2>Config Change Proposals (RFC-0017)</h2>
            <p className="muted">
              Tier 2 boundary-expanding config changes require out-of-band human approval. The device token can only
              read pending proposals targeted at this machine; approving inline requires an operator bearer token
              (never saved to disk).
            </p>
          </div>
          <div className="row-actions">
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={showAll}
                onChange={(ev) => onToggleShowAll(ev.target.checked)}
              />
              <span>Show decided / expired</span>
            </label>
            <button type="button" className="btn btn-sm" disabled={loading || !paired} onClick={onRefresh}>
              <IconRefresh className="icon-sm" />
              {loading ? "Refreshing..." : "Refresh"}
            </button>
          </div>
        </div>

        {error ? (
          <div className="banner banner--error" role="alert">
            <span>{error}</span>
          </div>
        ) : null}

        {!paired ? (
          <p className="muted">Pair this agent with graft-console first to inspect pending config proposals.</p>
        ) : proposals.length === 0 ? (
          <p className="muted">
            {showAll ? "No config proposals recorded for this agent." : "No pending config proposals."}
          </p>
        ) : (
          <div className="stack">
            {proposals.map((p) => {
              const isPending = p.status === "pending";
              const isBusy = busyId === p.id;
              const inlineOpen = expandedInlineId === p.id;
              return (
                <article key={p.id} className="card" aria-label={`Proposal ${p.id}`}>
                  <div className="card-header">
                    <div className="card-header-copy">
                      <h3>
                        <IconShield className="icon-sm" />{" "}
                        <code className="inline-code">{p.id}</code>{" "}
                        <span className={`badge badge--${statusTone(p.status)}`}>{p.status}</span>{" "}
                        <span className="badge badge--warn">Tier {p.risk_tier}</span>
                      </h3>
                      <p className="muted">
                        Base rev <code className="inline-code">{p.base_revision}</code> · Expires{" "}
                        {formatTS(p.expires_at)}
                        {p.reason ? ` · ${p.reason}` : ""}
                      </p>
                    </div>
                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => onOpenBrowser(p.approve_url)}
                      >
                        Open Approval Page
                        <IconArrowRight className="icon-sm" />
                      </button>
                      {isPending ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            setExpandedInlineId(inlineOpen ? null : p.id);
                            setOperatorToken("");
                            setInlineError("");
                          }}
                        >
                          {inlineOpen ? "Cancel Inline" : "Inline Token"}
                        </button>
                      ) : null}
                    </div>
                  </div>

                  {p.diff && p.diff.length > 0 ? (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Field</th>
                            <th>Change</th>
                            <th>Before</th>
                            <th>After</th>
                          </tr>
                        </thead>
                        <tbody>
                          {p.diff.map((d) => (
                            <tr key={`${p.id}-${d.path}`}>
                              <td>
                                <code className="inline-code">{d.path}</code>
                                {d.restart_required ? (
                                  <>
                                    {" "}
                                    <span className="badge badge--warn">restart</span>
                                  </>
                                ) : null}
                              </td>
                              <td>{d.classification}</td>
                              <td>
                                <code className="inline-code">{formatDiffValue(d.before)}</code>
                              </td>
                              <td>
                                <code className="inline-code">{formatDiffValue(d.after)}</code>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : null}

                  {isPending && inlineOpen ? (
                    <div className="stack">
                      <label className="field">
                        <span>Transient Operator Bearer Token (never saved)</span>
                        <input
                          type="password"
                          className="input"
                          autoComplete="off"
                          value={operatorToken}
                          placeholder="Paste GRAFT_ADMIN_TOKEN or operator bearer token"
                          onChange={(ev) => {
                            setOperatorToken(ev.target.value);
                            setInlineError("");
                          }}
                        />
                      </label>
                      {inlineError ? (
                        <div className="field-error" role="alert">
                          {inlineError}
                        </div>
                      ) : null}
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={isBusy}
                          onClick={() => void submitDecision(p.id, "approve")}
                        >
                          <IconCheck className="icon-sm" />
                          {isBusy ? "Submitting..." : "Approve"}
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          disabled={isBusy}
                          onClick={() => void submitDecision(p.id, "reject")}
                        >
                          <IconX className="icon-sm" />
                          Reject
                        </button>
                      </div>
                    </div>
                  ) : null}
                </article>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
