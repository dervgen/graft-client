import type React from "react";
import type { GitAccountSummary } from "../env";
import {
  IconAlertCircle,
  IconCheck,
  IconEye,
  IconEyeOff,
  IconKey,
  IconLock,
  IconRefresh,
  IconTrash,
  IconWarning,
} from "../icons";
import { statusTone } from "../types";

export interface GitTabProps {
  accounts: GitAccountSummary[];
  newProvider: "github" | "gitlab";
  newHost: string;
  newLabel: string;
  newToken: string;
  newAllowlist: string;
  showToken: boolean;
  gitErrors: Record<string, string>;
  addingGit: boolean;
  busyGitId: string | null;
  confirmDeleteGitId: string | null;
  hostInputRef: React.RefObject<HTMLInputElement | null>;
  tokenInputRef: React.RefObject<HTMLInputElement | null>;
  onChangeProvider: (provider: "github" | "gitlab") => void;
  onChangeHost: (host: string) => void;
  onChangeLabel: (label: string) => void;
  onChangeToken: (token: string) => void;
  onChangeAllowlist: (allowlist: string) => void;
  onToggleShowToken: () => void;
  onSubmitAdd: (ev: React.FormEvent) => void;
  onVerify: (acc: GitAccountSummary) => void;
  onRequestDelete: (id: string | null) => void;
  onConfirmDelete: (acc: GitAccountSummary) => void;
}

export function GitTab({
  accounts,
  newProvider,
  newHost,
  newLabel,
  newToken,
  newAllowlist,
  showToken,
  gitErrors,
  addingGit,
  busyGitId,
  confirmDeleteGitId,
  hostInputRef,
  tokenInputRef,
  onChangeProvider,
  onChangeHost,
  onChangeLabel,
  onChangeToken,
  onChangeAllowlist,
  onToggleShowToken,
  onSubmitAdd,
  onVerify,
  onRequestDelete,
  onConfirmDelete,
}: GitTabProps): React.JSX.Element {
  return (
    <div className="view-enter skeleton-stack">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>GitHub / GitLab Credentials</h1>
          <p className="page-desc">
            Tokens are encrypted locally with AES-256-GCM in <code className="inline-code">git-hosts.enc</code>{" "}
            and never sent to graft-server.
          </p>
        </div>
        <span className="badge badge--ok">
          <IconLock className="icon-sm" />
          Device-only vault
        </span>
      </header>

      <form className="card" aria-labelledby="git-add-heading" noValidate onSubmit={onSubmitAdd}>
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="git-add-heading">Add Host Credential</h2>
            <p className="muted">Supports GitHub.com, GitHub Enterprise, GitLab.com, and self-hosted GitLab.</p>
          </div>
        </div>
        <div className="card-body">
          <div className="grid-2">
            <div className="field">
              <label htmlFor="git-provider" className="field-label">Provider</label>
              <select
                id="git-provider"
                value={newProvider}
                onChange={(e) => onChangeProvider(e.target.value as "github" | "gitlab")}
              >
                <option value="github">GitHub / Enterprise</option>
                <option value="gitlab">GitLab / Self-Hosted</option>
              </select>
            </div>

            <div className="field">
              <label htmlFor="git-host" className="field-label">Host URL</label>
              <input
                ref={hostInputRef}
                id="git-host"
                name="host"
                type="url"
                required
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={newHost}
                aria-invalid={gitErrors.host ? "true" : undefined}
                aria-describedby={gitErrors.host ? "err-git-host" : undefined}
                onChange={(e) => onChangeHost(e.target.value)}
              />
              {gitErrors.host ? <p id="err-git-host" className="field-error">{gitErrors.host}</p> : null}
            </div>

            <div className="field">
              <label htmlFor="git-label" className="field-label">Label (optional)</label>
              <input
                id="git-label"
                name="label"
                type="text"
                placeholder={newProvider === "gitlab" ? "Work GitLab" : "Work GitHub"}
                value={newLabel}
                onChange={(e) => onChangeLabel(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor="git-token" className="field-label">
                Personal Access Token <span aria-hidden="true">*</span>
              </label>
              <div className="password-wrap">
                <input
                  ref={tokenInputRef}
                  id="git-token"
                  name="token"
                  type={showToken ? "text" : "password"}
                  required
                  autoComplete="new-password"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={newToken}
                  aria-invalid={gitErrors.token ? "true" : undefined}
                  aria-describedby={gitErrors.token ? "err-git-token" : "hint-git-token"}
                  onChange={(e) => onChangeToken(e.target.value)}
                />
                <button
                  type="button"
                  className="password-toggle"
                  aria-pressed={showToken}
                  aria-label={showToken ? "Hide token" : "Show token"}
                  onClick={onToggleShowToken}
                >
                  {showToken ? <IconEyeOff className="icon-sm" /> : <IconEye className="icon-sm" />}
                </button>
              </div>
              {gitErrors.token ? (
                <p id="err-git-token" className="field-error">{gitErrors.token}</p>
              ) : (
                <p id="hint-git-token" className="field-hint">Stored encrypted on disk; only a masked hint is shown afterward.</p>
              )}
            </div>
          </div>

          <div className="field">
            <label htmlFor="git-allowlist" className="field-label">Repository Allowlist (optional)</label>
            <input
              id="git-allowlist"
              name="allowlist"
              type="text"
              placeholder="org/repo, org/*"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={newAllowlist}
              aria-describedby="hint-git-allowlist"
              onChange={(e) => onChangeAllowlist(e.target.value)}
            />
            <p id="hint-git-allowlist" className="field-hint">Comma-separated repository patterns restricting token scope.</p>
          </div>
        </div>
        <div className="card-footer">
          <span className="muted">Encrypted immediately before saving to disk.</span>
          <button type="submit" className="btn btn-primary" disabled={addingGit}>
            <IconLock className="icon-sm" />
            {addingGit ? "Encrypting..." : "Save Encrypted Token"}
          </button>
        </div>
      </form>

      <section className="card" aria-labelledby="git-list-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="git-list-heading">Configured Accounts ({accounts.length})</h2>
            <p className="muted">Verify tokens against the configured host or revoke them from the local vault.</p>
          </div>
        </div>
        {accounts.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon"><IconKey className="icon-lg" /></span>
            <p className="empty-title">No Git credentials stored yet</p>
            <p className="empty-desc">
              Add a GitHub or GitLab personal access token above to enable local cloning and PR operations.
            </p>
          </div>
        ) : (
          <ul className="flat-list">
            {accounts.map((acc) => {
              const tone = statusTone(acc.status);
              const isBusy = busyGitId === acc.id;
              const confirming = confirmDeleteGitId === acc.id;
              return (
                <li className="flat-row" key={acc.id}>
                  <div className="flat-row-main">
                    <div className="op-head">
                      <strong>{acc.label}</strong>
                      <span className="badge">{acc.provider}</span>
                      <span className={`badge badge--${tone}`}>
                        {tone === "ok" ? <IconCheck className="icon-sm" /> : tone === "danger" ? <IconAlertCircle className="icon-sm" /> : <IconWarning className="icon-sm" />}
                        {acc.status}
                      </span>
                      {acc.is_default ? <span className="badge">default</span> : null}
                    </div>
                    <div className="op-meta">
                      <span>{acc.host}</span>
                      <span>· {acc.masked_hint}</span>
                      {acc.username ? <span>· @{acc.username}</span> : null}
                    </div>
                    {acc.repo_allowlist && acc.repo_allowlist.length > 0 ? (
                      <div className="chip-list">
                        {acc.repo_allowlist.map((pat) => (
                          <span key={pat} className="chip">{pat}</span>
                        ))}
                      </div>
                    ) : null}
                    {acc.last_error ? (
                      <p className="field-error">Last error: {acc.last_error}</p>
                    ) : null}
                  </div>
                  <div className="row">
                    {confirming ? (
                      <>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-solid"
                          disabled={isBusy}
                          aria-label={`Confirm delete ${acc.label}`}
                          onClick={() => onConfirmDelete(acc)}
                        >
                          {isBusy ? "Deleting..." : "Confirm Delete"}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={isBusy}
                          onClick={() => onRequestDelete(null)}
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={isBusy}
                          aria-label={`Verify ${acc.label}`}
                          onClick={() => onVerify(acc)}
                        >
                          <IconRefresh className="icon-sm" />
                          {isBusy ? "Checking..." : "Verify"}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-ghost"
                          disabled={isBusy}
                          aria-label={`Delete ${acc.label}`}
                          onClick={() => onRequestDelete(acc.id)}
                        >
                          <IconTrash className="icon-sm" />
                          Delete
                        </button>
                      </>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
