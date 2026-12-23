import { useMemo, useState } from "react";
import type React from "react";
import type { LocalPluginSummary, PluginPresetSummary } from "../env";
import { IconAlertCircle, IconCheck, IconKey, IconRefresh, IconShield, IconTrash, IconWarning } from "../icons";
import { formatTS } from "../types";

export interface PluginsTabProps {
  plugins: LocalPluginSummary[];
  catalog: PluginPresetSummary[];
  loading: boolean;
  busyId: string | null;
  error: string;
  onRefresh: () => void;
  onAddPreset: (id: string, authMode?: string) => Promise<void>;
  onTogglePlugin: (id: string, enabled: boolean) => Promise<void>;
  onLoginOAuth: (id: string) => Promise<void>;
  onLogoutOAuth: (id: string) => Promise<void>;
  onRemovePlugin: (id: string) => Promise<void>;
}

function oauthBadgeTone(status: string): "ok" | "warn" | "danger" {
  if (status === "valid") return "ok";
  if (status === "auth_expired") return "danger";
  return "warn";
}

export function PluginsTab({
  plugins,
  catalog,
  loading,
  busyId,
  error,
  onRefresh,
  onAddPreset,
  onTogglePlugin,
  onLoginOAuth,
  onLogoutOAuth,
  onRemovePlugin,
}: PluginsTabProps): React.JSX.Element {
  const [category, setCategory] = useState<string>("all");
  const [search, setSearch] = useState<string>("");
  const [confirmRemoveId, setConfirmRemoveId] = useState<string | null>(null);

  const configuredIds = useMemo(() => new Set(plugins.map((p) => p.id.toLowerCase())), [plugins]);

  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const p of catalog) {
      if (p.category) set.add(p.category);
    }
    return ["all", ...Array.from(set).sort()];
  }, [catalog]);

  const filteredCatalog = useMemo(() => {
    const q = search.trim().toLowerCase();
    return catalog.filter((p) => {
      if (category !== "all" && p.category !== category) return false;
      if (!q) return true;
      return (
        p.id.toLowerCase().includes(q) ||
        p.name.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q)
      );
    });
  }, [catalog, category, search]);

  return (
    <section className="view-enter skeleton-stack" aria-label="Local MCP plugins">
      <div className="card">
        <div className="card-header">
          <div className="card-header-copy">
            <h2>Configured MCP Plugins ({plugins.length})</h2>
            <p className="muted">
              Plugins start disabled with least-privilege risk tiers. OAuth 2.1 tokens stay encrypted locally on this
              machine (never uploaded to graft-console).
            </p>
          </div>
          <div className="row">
            <button type="button" className="btn btn-sm" disabled={loading} onClick={onRefresh}>
              <IconRefresh className="icon-sm" />
              {loading ? "Refreshing..." : "Refresh"}
            </button>
          </div>
        </div>

        {error ? (
          <div className="card-body">
            <div className="banner banner--error" role="alert">
              <div className="banner-body">
                <IconAlertCircle className="icon-sm" />
                <span>{error}</span>
              </div>
            </div>
          </div>
        ) : null}

        {plugins.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">
              <IconShield className="icon-lg" />
            </span>
            <p className="empty-title">No MCP plugins configured yet</p>
            <p className="empty-desc">
              Add a curated preset below (e.g. Notion, Linear, Jira, Obsidian) to connect external collaboration tools
              safely.
            </p>
          </div>
        ) : (
          <ul className="flat-list">
            {plugins.map((p) => {
              const isBusy = busyId === p.id;
              const confirming = confirmRemoveId === p.id;
              const oa = p.oauth_status;
              return (
                <li className="flat-row" key={p.id}>
                  <div className="flat-row-main">
                    <div className="op-head">
                      <strong>{p.preset_name || p.id}</strong>
                      <code className="inline-code">{p.id}</code>
                      <span className={`badge badge--${p.enabled ? "ok" : "warn"}`}>
                        {p.enabled ? "enabled" : "disabled"}
                      </span>
                      <span className="badge">{p.transport}</span>
                      <span className="badge">Tier {p.max_tier}</span>
                      {p.auth_mode && p.auth_mode !== "none" ? (
                        <span className="badge">{p.auth_mode}</span>
                      ) : null}
                      {oa ? (
                        <span className={`badge badge--${oauthBadgeTone(oa.status)}`}>
                          {oa.status === "valid" ? (
                            <IconCheck className="icon-sm" />
                          ) : oa.status === "auth_expired" ? (
                            <IconAlertCircle className="icon-sm" />
                          ) : (
                            <IconWarning className="icon-sm" />
                          )}
                          oauth: {oa.status}
                        </span>
                      ) : null}
                    </div>
                    <div className="op-meta">
                      {p.url ? <span>{p.url}</span> : p.command ? <span>{p.command}</span> : null}
                      {oa?.expires_at ? <span>· expires {formatTS(oa.expires_at)}</span> : null}
                    </div>
                    {oa?.last_error ? <p className="field-error">OAuth error: {oa.last_error}</p> : null}
                    {p.install_hint ? <p className="muted">{p.install_hint}</p> : null}
                  </div>

                  <div className="row">
                    {p.auth_mode === "oauth2" ? (
                      <>
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          disabled={isBusy}
                          onClick={() => void onLoginOAuth(p.id)}
                        >
                          <IconKey className="icon-sm" />
                          {oa?.status === "valid" ? "Re-login" : "OAuth Login"}
                        </button>
                        {oa && oa.status !== "not_logged_in" ? (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={isBusy}
                            onClick={() => void onLogoutOAuth(p.id)}
                          >
                            Logout
                          </button>
                        ) : null}
                      </>
                    ) : null}

                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={isBusy}
                      onClick={() => void onTogglePlugin(p.id, !p.enabled)}
                    >
                      {p.enabled ? "Disable" : "Enable"}
                    </button>

                    {confirming ? (
                      <>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-solid"
                          disabled={isBusy}
                          onClick={() => {
                            setConfirmRemoveId(null);
                            void onRemovePlugin(p.id);
                          }}
                        >
                          Confirm Remove
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={isBusy}
                          onClick={() => setConfirmRemoveId(null)}
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-sm btn-danger-ghost"
                        disabled={isBusy}
                        onClick={() => setConfirmRemoveId(p.id)}
                      >
                        <IconTrash className="icon-sm" />
                        Remove
                      </button>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-header-copy">
            <h2>Curated Preset Catalog ({catalog.length})</h2>
            <p className="muted">
              Filter by category (Productivity, Knowledge, Web, 3D, Data) and add presets disabled by default.
            </p>
          </div>
        </div>
        <div className="card-body">
          <div className="grid-2">
            <div className="field">
              <label htmlFor="plugin-cat-filter" className="field-label">
                Category
              </label>
              <select
                id="plugin-cat-filter"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
              >
                {categories.map((c) => (
                  <option key={c} value={c}>
                    {c === "all" ? "All categories" : c}
                  </option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="plugin-search" className="field-label">
                Search presets
              </label>
              <input
                id="plugin-search"
                type="text"
                placeholder="Search Notion, Linear, Jira, Obsidian..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
          </div>
        </div>
        <ul className="flat-list">
          {filteredCatalog.map((preset) => {
            const added = configuredIds.has(preset.id.toLowerCase());
            const isBusy = busyId === preset.id;
            const supportsOAuth = preset.transport === "streamable_http";
            return (
              <li className="flat-row" key={preset.id}>
                <div className="flat-row-main">
                  <div className="op-head">
                    <strong>{preset.name}</strong>
                    <code className="inline-code">{preset.id}</code>
                    <span className="badge">{preset.category}</span>
                    <span className="badge">{preset.transport}</span>
                    {preset.default_max_tier ? <span className="badge">Tier {preset.default_max_tier}</span> : null}
                  </div>
                  <div className="op-meta">
                    <span>{preset.description}</span>
                  </div>
                </div>
                <div className="row">
                  {added ? (
                    <span className="badge badge--ok">Configured</span>
                  ) : (
                    <>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={isBusy}
                        onClick={() => void onAddPreset(preset.id)}
                      >
                        Add Preset
                      </button>
                      {supportsOAuth ? (
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          disabled={isBusy}
                          onClick={() => void onAddPreset(preset.id, "oauth2")}
                        >
                          Add (OAuth 2.1)
                        </button>
                      ) : null}
                    </>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </section>
  );
}
