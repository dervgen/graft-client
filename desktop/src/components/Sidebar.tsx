import type React from "react";
import {
  BrandMark,
  IconActivity,
  IconFolder,
  IconKey,
  IconMonitor,
  IconMoon,
  IconOverview,
  IconShield,
  IconSliders,
  IconSun,
  IconTerminal,
} from "../icons";
import {
  PALETTE_OPTIONS,
  type AgentStatus,
  type ColorPalette,
  type Tab,
  type ThemePreference,
} from "../types";

const NAV_ITEMS: Array<{ id: Tab; label: string; icon: React.JSX.Element }> = [
  { id: "overview", label: "Overview", icon: <IconOverview /> },
  { id: "workdirs", label: "Workdirs", icon: <IconFolder /> },
  { id: "proposals", label: "Proposals", icon: <IconShield /> },
  { id: "plugins", label: "MCP Plugins", icon: <IconTerminal /> },
  { id: "activity", label: "Activity & Logs", icon: <IconActivity /> },
  { id: "resources", label: "Resources & Logging", icon: <IconSliders /> },
  { id: "directories", label: "Directory Access", icon: <IconFolder /> },
  { id: "git", label: "GitHub / GitLab", icon: <IconKey /> },
];

export interface SidebarProps {
  tab: Tab;
  theme: ThemePreference;
  palette: ColorPalette;
  systemDark: boolean;
  status: AgentStatus | null;
  bridgeMissing: boolean;
  isDirty: boolean;
  workdirsCount: number;
  pendingProposalsCount: number;
  accountsCount: number;
  projectsCount: number;
  onSelectTab: (next: Tab) => void;
  onChangePalette: (next: ColorPalette) => void;
  onChangeTheme: (next: ThemePreference) => void;
}

export function Sidebar({
  tab,
  theme,
  palette,
  systemDark,
  status,
  bridgeMissing,
  isDirty,
  workdirsCount,
  pendingProposalsCount,
  accountsCount,
  projectsCount,
  onSelectTab,
  onChangePalette,
  onChangeTheme,
}: SidebarProps): React.JSX.Element {
  return (
    <aside className="sidebar" aria-label="Workspace sidebar">
      <div className="brand-header">
        <BrandMark />
        <div className="brand-copy">
          <span className="brand-name">graft-agent</span>
          <span className="brand-sub">Local Console</span>
        </div>
      </div>

      <nav className="nav-list" aria-label="Primary">
        {NAV_ITEMS.map((item) => {
          const active = tab === item.id;
          const badge =
            item.id === "workdirs" && workdirsCount > 0
              ? String(workdirsCount)
              : item.id === "proposals" && pendingProposalsCount > 0
                ? String(pendingProposalsCount)
                : item.id === "git" && accountsCount > 0
                  ? String(accountsCount)
                  : item.id === "directories" && projectsCount > 0
                    ? String(projectsCount)
                    : null;
          const showDirtyDot =
            isDirty && (item.id === "overview" || item.id === "resources" || item.id === "directories");
          return (
            <button
              key={item.id}
              type="button"
              className="nav-btn"
              aria-current={active ? "page" : undefined}
              onClick={() => onSelectTab(item.id)}
            >
              <span className="nav-btn-lead">
                {item.icon}
                <span className="nav-btn-label">{item.label}</span>
              </span>
              {showDirtyDot ? (
                <>
                  <span className="nav-dot" title="Unsaved changes" aria-hidden="true" />
                  <span className="visually-hidden"> (unsaved changes)</span>
                </>
              ) : badge ? (
                <span className="nav-count">{badge}</span>
              ) : null}
            </button>
          );
        })}
      </nav>

      <div className="sidebar-footer">
        <div className="sidebar-status">
          <span className="status-dot-label">
            <span
              className={`status-dot ${
                status?.daemon
                  ? status.paused ||
                    status.state === "paused" ||
                    status.state === "auth_required" ||
                    status.state === "quota_exceeded"
                    ? "status-dot--warn"
                    : status.state === "online"
                      ? "status-dot--ok"
                      : "status-dot--warn"
                  : status?.paired && (status.tunnel_state === "online" || status.external_tunnel_active)
                    ? "status-dot--ok"
                    : "status-dot--warn"
              }`}
              aria-hidden="true"
            />
            <span>
              {status
                ? status.daemon
                  ? status.paused || status.state === "paused"
                    ? "Paused"
                    : status.state === "auth_required"
                      ? "Auth required"
                      : status.state === "quota_exceeded"
                        ? "Quota exceeded"
                        : status.state === "online"
                          ? "Online"
                          : status.state || "Connecting"
                  : status.paired
                    ? status.tunnel_state === "online"
                      ? "Online"
                      : status.tunnel_state === "connecting" || status.tunnel_state === "starting"
                        ? "Connecting"
                        : status.tunnel_state === "auth_required"
                          ? "Auth required"
                          : status.tunnel_state === "quota_exceeded"
                            ? "Quota exceeded"
                            : status.tunnel_state === "error"
                              ? "Error"
                              : status.external_tunnel_active
                                ? "CLI active"
                                : "Disconnected"
                    : "Unpaired"
                : bridgeMissing
                  ? "Unavailable"
                  : "Connecting"}
            </span>
          </span>
          {status?.version ? <span className="mono tabular">v{status.version}</span> : null}
        </div>

        <div className="palette-bar">
          <span className="palette-bar-label" id="sidebar-palette-label">
            Palette
          </span>
          <div className="palette-swatches" role="group" aria-labelledby="sidebar-palette-label">
            {PALETTE_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                className="palette-swatch"
                data-preview-palette={opt.id}
                aria-pressed={palette === opt.id}
                aria-label={`${opt.name} theme (${opt.desc})`}
                title={opt.name}
                onClick={() => onChangePalette(opt.id)}
              >
                <span className="palette-swatch-dot" aria-hidden="true" />
              </button>
            ))}
          </div>
        </div>

        <div className="theme-switch" role="group" aria-label="Color mode">
          <button
            type="button"
            className="theme-opt"
            aria-pressed={theme === "system"}
            aria-label={`Follow system theme (currently ${systemDark ? "dark" : "light"})`}
            title={`System (${systemDark ? "dark" : "light"})`}
            onClick={() => onChangeTheme("system")}
          >
            <IconMonitor className="icon-sm" />
            <span>Auto</span>
          </button>
          <button
            type="button"
            className="theme-opt"
            aria-pressed={theme === "light"}
            aria-label="Light theme"
            onClick={() => onChangeTheme("light")}
          >
            <IconSun className="icon-sm" />
            <span>Light</span>
          </button>
          <button
            type="button"
            className="theme-opt"
            aria-pressed={theme === "dark"}
            aria-label="Dark theme"
            onClick={() => onChangeTheme("dark")}
          >
            <IconMoon className="icon-sm" />
            <span>Dark</span>
          </button>
        </div>
      </div>
    </aside>
  );
}
