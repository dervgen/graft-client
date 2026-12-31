import type React from "react";
import type { AgentConfig } from "../env";
import { IconAlertCircle, IconCheck, IconInfo, IconRefresh, IconWarning, IconX } from "../icons";
import type { AgentStatus } from "../types";
import { HealthWarningsBanner } from "./DaemonControls";

export interface BannerNotice {
  tone: "success" | "info" | "warn";
  text: string;
}

export interface AppStatusBannersProps {
  error: string;
  notice: BannerNotice | null;
  status: AgentStatus | null;
  dirtyTabs: boolean;
  cfg: AgentConfig | null;
  saving: boolean;
  initialLoading: boolean;
  bridgeMissing: boolean;
  onRetry: () => void;
  onDismissError: () => void;
  onDismissNotice: () => void;
  onDiscardChanges: () => void;
  onSaveConfig: (next: AgentConfig) => void;
}

export function AppStatusBanners({
  error,
  notice,
  status,
  dirtyTabs,
  cfg,
  saving,
  initialLoading,
  bridgeMissing,
  onRetry,
  onDismissError,
  onDismissNotice,
  onDiscardChanges,
  onSaveConfig,
}: AppStatusBannersProps): React.JSX.Element {
  return (
    <>
      {error ? (
        <div className="banner banner--error" role="alert">
          <div className="banner-body">
            <IconAlertCircle />
            <span>{error}</span>
          </div>
          <div className="banner-actions">
            {!status ? (
              <button type="button" className="btn btn-sm" onClick={onRetry}>
                Retry
              </button>
            ) : null}
            <button
              type="button"
              className="btn btn-icon"
              aria-label="Dismiss error"
              onClick={onDismissError}
            >
              <IconX className="icon-sm" />
            </button>
          </div>
        </div>
      ) : null}

      <div role="status" aria-live="polite" aria-atomic="true">
        {notice ? (
          <div className={`banner banner--${notice.tone}`}>
            <div className="banner-body">
              {notice.tone === "success" ? (
                <IconCheck />
              ) : notice.tone === "warn" ? (
                <IconWarning />
              ) : (
                <IconInfo />
              )}
              <span>{notice.text}</span>
            </div>
            <button
              type="button"
              className="btn btn-icon"
              aria-label="Dismiss notice"
              onClick={onDismissNotice}
            >
              <IconX className="icon-sm" />
            </button>
          </div>
        ) : null}
      </div>

      <HealthWarningsBanner warnings={status?.health_warnings} />

      {dirtyTabs && cfg ? (
        <div className="banner banner--warn" role="status">
          <div className="banner-body">
            <IconWarning />
            <span>You have unsaved configuration changes.</span>
          </div>
          <div className="banner-actions">
            <button type="button" className="btn btn-sm" onClick={onDiscardChanges} disabled={saving}>
              Discard
            </button>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={saving}
              onClick={() => onSaveConfig(cfg)}
            >
              {saving ? "Saving..." : "Save changes"}
            </button>
          </div>
        </div>
      ) : null}

      {initialLoading ? (
        <div className="skeleton-stack" aria-busy="true" aria-label="Loading agent status">
          <div className="skeleton skeleton-hero" />
          <div className="skeleton-kpis">
            <div className="skeleton skeleton-kpi" />
            <div className="skeleton skeleton-kpi" />
            <div className="skeleton skeleton-kpi" />
            <div className="skeleton skeleton-kpi" />
          </div>
          <div className="skeleton skeleton-card" />
        </div>
      ) : null}

      {!initialLoading && !status && bridgeMissing ? (
        <section className="card empty-state" aria-label="Desktop bridge unavailable">
          <span className="empty-icon">
            <IconAlertCircle className="icon-lg" />
          </span>
          <p className="empty-title">Desktop bridge unavailable</p>
          <p className="empty-desc">
            This UI communicates with your local <code className="inline-code nowrap">graft-agent</code> over an isolated Electron IPC bridge. Open it via the desktop app or use the CLI directly.
          </p>
          <button type="button" className="btn btn-sm" onClick={onRetry}>
            <IconRefresh className="icon-sm" />
            Retry connection
          </button>
        </section>
      ) : null}
    </>
  );
}
