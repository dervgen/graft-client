import type React from "react";
import type { AgentConfig, ProjectConfig } from "../env";
import { IconFolder, IconPlus, IconShield, IconTrash, IconWarning } from "../icons";

export interface DirectoriesTabProps {
  cfg: AgentConfig;
  isDirty: boolean;
  saving: boolean;
  onChangeCfg: (next: AgentConfig) => void;
  onDiscard: () => void;
  onSave: (next: AgentConfig, message: string) => void;
  onAddAllowedRoot: () => void;
  onAddProject: () => void;
  onUpdateProject: (idx: number, patch: Partial<ProjectConfig>) => void;
}

export function DirectoriesTab({
  cfg,
  isDirty,
  saving,
  onChangeCfg,
  onDiscard,
  onSave,
  onAddAllowedRoot,
  onAddProject,
  onUpdateProject,
}: DirectoriesTabProps): React.JSX.Element {
  return (
    <div className="view-enter skeleton-stack">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>Directory Access</h1>
          <p className="page-desc">
            Limit which local folders may be mounted and choose whether AI sessions edit an isolated clone or your live checkout.
          </p>
        </div>
        <div className="page-actions">
          {isDirty ? (
            <button type="button" className="btn" onClick={onDiscard} disabled={saving}>
              Discard
            </button>
          ) : null}
          <button
            type="button"
            className="btn btn-primary"
            disabled={saving}
            onClick={() => onSave(cfg, "Directory settings saved locally.")}
          >
            {saving ? "Saving..." : "Save Directories"}
          </button>
        </div>
      </header>

      <section className="card" aria-labelledby="roots-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="roots-heading">Allowed Root Directories</h2>
            <p className="muted">When non-empty, mounting projects outside these root folders is blocked locally.</p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onAddAllowedRoot}>
            <IconPlus className="icon-sm" />
            Add Root
          </button>
        </div>
        {(cfg.allowed_roots ?? []).length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon"><IconShield className="icon-lg" /></span>
            <p className="empty-title">No root restriction configured</p>
            <p className="empty-desc">
              Add one or more parent directories (e.g. your workspace folder) to enforce a strict mount ceiling.
            </p>
          </div>
        ) : (
          <ul className="flat-list">
            {(cfg.allowed_roots ?? []).map((root) => (
              <li className="flat-row" key={root}>
                <div className="flat-row-main">
                  <code className="path-code">{root}</code>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-danger-ghost"
                  aria-label={`Remove allowed root ${root}`}
                  onClick={() =>
                    onChangeCfg({ ...cfg, allowed_roots: (cfg.allowed_roots ?? []).filter((r) => r !== root) })
                  }
                >
                  <IconTrash className="icon-sm" />
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card" aria-labelledby="projects-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="projects-heading">Mounted Projects</h2>
            <p className="muted">
              Default <code className="inline-code">clone</code> isolates AI edits from your live working directory.
            </p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onAddProject}>
            <IconPlus className="icon-sm" />
            Mount Project
          </button>
        </div>
        {(cfg.projects ?? []).length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon"><IconFolder className="icon-lg" /></span>
            <p className="empty-title">No projects mounted yet</p>
            <p className="empty-desc">
              Choose a local repository directory to expose it to remote sessions strictly by alias.
            </p>
          </div>
        ) : (
          <ul className="flat-list">
            {(cfg.projects ?? []).map((proj, idx) => {
              const strategy = proj.checkout_strategy ?? "clone";
              return (
                <li className="flat-row" key={`${proj.alias}-${idx}`}>
                  <div className="flat-row-main">
                    <div className="row">
                      <strong>{proj.alias}</strong>
                      <span className={`badge ${strategy === "direct" ? "badge--warn" : "badge--ok"}`}>
                        {strategy === "direct" ? <IconWarning className="icon-sm" /> : <IconShield className="icon-sm" />}
                        {strategy}
                      </span>
                    </div>
                    <code className="path-code">{proj.path}</code>
                  </div>
                  <div className="project-controls">
                    <label htmlFor={`proj-mode-${idx}`} className="visually-hidden">
                      Default mode for {proj.alias}
                    </label>
                    <select
                      id={`proj-mode-${idx}`}
                      className="project-select"
                      value={proj.default_mode}
                      onChange={(e) =>
                        onUpdateProject(idx, { default_mode: e.target.value as ProjectConfig["default_mode"] })
                      }
                    >
                      <option value="read">read</option>
                      <option value="write">write</option>
                      <option value="exec">exec</option>
                    </select>
                    <label htmlFor={`proj-strat-${idx}`} className="visually-hidden">
                      Checkout strategy for {proj.alias}
                    </label>
                    <select
                      id={`proj-strat-${idx}`}
                      className="project-select"
                      value={strategy}
                      onChange={(e) =>
                        onUpdateProject(idx, {
                          checkout_strategy: e.target.value as ProjectConfig["checkout_strategy"],
                        })
                      }
                    >
                      <option value="clone">clone (isolated)</option>
                      <option value="direct">direct (live)</option>
                    </select>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger-ghost"
                      aria-label={`Remove project ${proj.alias}`}
                      onClick={() =>
                        onChangeCfg({ ...cfg, projects: (cfg.projects ?? []).filter((_, i) => i !== idx) })
                      }
                    >
                      <IconTrash className="icon-sm" />
                      Remove
                    </button>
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
