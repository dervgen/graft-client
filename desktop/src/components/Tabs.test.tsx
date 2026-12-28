import { createRef } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { AgentConfig, GitAccountSummary } from "../env";
import {
  CommandsPanel,
  FilesPanel,
  PullRequestsPanel,
  SessionsPanel,
} from "./AuditTables";
import {
  ApprovalPromptModal,
  DaemonToolbarActions,
  DependencyHealthCard,
  HealthWarningsBanner,
  LocalIncidentsCard,
} from "./DaemonControls";
import { DirectoriesTab } from "./DirectoriesTab";
import { GitTab } from "./GitTab";
import { OverviewTab } from "./OverviewTab";
import { normalizeConfigSnapshot } from "../types";
import { ResourcesTab } from "./ResourcesTab";

const baseConfig: AgentConfig = {
  console_url: "https://console.example.com",
  agent_id: "agt_1",
  agent_name: "dev-box",
  data_dir: "/tmp/graft",
  max_mode: "exec",
  max_exec_concurrency: 2,
  allowed_roots: ["/work"],
  projects: [
    {
      alias: "demo",
      path: "/work/demo",
      default_mode: "write",
      checkout_strategy: "clone",
    },
  ],
  resources: {
    max_memory_mb: 2048,
    tmpfs_mb: 10240,
    max_disk_gb: 20,
    command_timeout_seconds: 120,
  },
  logging: {
    retention_days: 3,
    max_file_mb: 20,
    payload_mode: "preview",
    level: "info",
  },
};

describe("AuditTables panels", () => {
  it("renders rows and empty states across all four SQLite views", () => {
    const { rerender } = render(
      <SessionsPanel
        hidden={false}
        sessions={[
          {
            session_id: "sess_1",
            agent_id: "agt_1",
            workspace_id: "ws_1",
            repo: "acme/demo",
            status: "active",
            started_at: "2026-12-21T10:00:00Z",
            last_active_at: "2026-12-21T10:05:00Z",
            op_count: 5,
            cmd_count: 1,
            file_count: 3,
            pr_count: 1,
          },
        ]}
      />,
    );
    expect(screen.getByText("sess_1")).toBeInTheDocument();
    expect(screen.getByText("acme/demo")).toBeInTheDocument();

    const onConfirmClear = vi.fn();
    rerender(
      <CommandsPanel
        hidden={false}
        commands={[
          {
            id: "cmd_ok",
            operation_id: "op_1",
            status: "completed",
            exit_code: 0,
            started_at: "2026-12-21T10:00:00Z",
            finished_at: "2026-12-21T10:00:01Z",
          },
          {
            id: "cmd_fail",
            operation_id: "op_2",
            status: "failed",
            exit_code: 2,
            started_at: "2026-12-21T10:01:00Z",
            finished_at: "2026-12-21T10:01:01Z",
          },
        ]}
        canClear
        confirmClear
        onRequestClear={vi.fn()}
        onCancelClear={vi.fn()}
        onConfirmClear={onConfirmClear}
      />,
    );
    expect(screen.getByText("0")).toHaveClass("badge", "badge--ok");
    expect(screen.getByText("2")).toHaveClass("badge", "badge--danger");
    fireEvent.click(screen.getByRole("button", { name: "Confirm Clear" }));
    expect(onConfirmClear).toHaveBeenCalledTimes(1);

    rerender(<CommandsPanel hidden={false} commands={[]} />);
    expect(screen.getByText("No command runs recorded yet.")).toBeInTheDocument();

    rerender(
      <FilesPanel
        hidden={false}
        files={[
          {
            id: 1,
            operation_id: "op_1",
            session_id: "sess_1",
            workspace_id: "ws_1",
            path: "src/main.go",
            access_kind: "edit",
            created_at: "2026-12-21T10:01:00Z",
          },
        ]}
      />,
    );
    expect(screen.getByText("src/main.go")).toBeInTheDocument();
    expect(screen.getByText("edit")).toBeInTheDocument();

    rerender(
      <PullRequestsPanel
        hidden={false}
        pullRequests={[
          {
            id: "pr_1",
            session_id: "sess_1",
            repo: "acme/demo",
            provider: "github",
            pr_number: 42,
            branch: "feat/x",
            title: "Ship X",
            pr_url: "https://github.com/acme/demo/pull/42",
            status: "open",
            created_at: "2026-12-21T10:02:00Z",
            updated_at: "2026-12-21T10:02:00Z",
          },
        ]}
      />,
    );
    expect(screen.getByText("#42")).toBeInTheDocument();
    expect(screen.getByText("Ship X")).toBeInTheDocument();
  });
});

describe("Extracted settings tabs", () => {
  it("submits ResourcesTab and clears field errors on edit", () => {
    const onSave = vi.fn();
    const onClearError = vi.fn();
    const onChangeCfg = vi.fn();
    render(
      <ResourcesTab
        cfg={baseConfig}
        logging={baseConfig.logging!}
        cfgErrors={{ max_memory_mb: "Too low" }}
        isDirty
        saving={false}
        onChangeCfg={onChangeCfg}
        onClearError={onClearError}
        onDiscard={vi.fn()}
        onSave={onSave}
      />,
    );
    expect(screen.getByText("Too low")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Max Memory per Command"), { target: { value: "4096" } });
    expect(onClearError).toHaveBeenCalledWith("max_memory_mb");
    expect(onChangeCfg).toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Save Settings" }));
    expect(onSave).toHaveBeenCalledWith(baseConfig, "Resource and logging settings saved locally.");
  });

  it("renders auto-update controls and clears interval/window errors", () => {
    const onClearError = vi.fn();
    const onChangeCfg = vi.fn();
    render(
      <ResourcesTab
        cfg={baseConfig}
        logging={baseConfig.logging!}
        cfgErrors={{ update_interval_hours: "Bad interval", maintenance_window: "Bad window" }}
        isDirty={false}
        saving={false}
        onChangeCfg={onChangeCfg}
        onClearError={onClearError}
        onDiscard={vi.fn()}
        onSave={vi.fn()}
      />,
    );
    expect(screen.getByLabelText("Update Mode")).toHaveValue("apply");
    expect(screen.getByText("Bad interval")).toBeInTheDocument();
    expect(screen.getByText("Bad window")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Check Interval"), { target: { value: "12" } });
    expect(onClearError).toHaveBeenCalledWith("update_interval_hours");
    fireEvent.change(screen.getByLabelText("Maintenance Window (optional)"), { target: { value: "02:00-05:00" } });
    expect(onClearError).toHaveBeenCalledWith("maintenance_window");
    fireEvent.change(screen.getByLabelText("Update Mode"), { target: { value: "off" } });
    expect(onChangeCfg).toHaveBeenCalled();
  });

  it("renders DirectoriesTab mounts and removes allowed roots", () => {
    const onChangeCfg = vi.fn();
    render(
      <DirectoriesTab
        cfg={baseConfig}
        isDirty={false}
        saving={false}
        onChangeCfg={onChangeCfg}
        onDiscard={vi.fn()}
        onSave={vi.fn()}
        onAddAllowedRoot={vi.fn()}
        onAddProject={vi.fn()}
        onUpdateProject={vi.fn()}
      />,
    );
    expect(screen.getByText("/work")).toBeInTheDocument();
    expect(screen.getByText("demo")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Remove allowed root /work" }));
    expect(onChangeCfg).toHaveBeenCalledWith({ ...baseConfig, allowed_roots: [] });
  });

  it("handles GitTab delete confirmation flow", () => {
    const onRequestDelete = vi.fn();
    const onConfirmDelete = vi.fn();
    const acc: GitAccountSummary = {
      id: "git_1",
      provider: "github",
      host: "https://github.com",
      label: "Work GH",
      masked_hint: "ghp_***1234",
      status: "verified",
    };
    const { rerender } = render(
      <GitTab
        accounts={[acc]}
        newProvider="github"
        newHost="https://github.com"
        newLabel=""
        newToken=""
        newAllowlist=""
        showToken={false}
        gitErrors={{}}
        addingGit={false}
        busyGitId={null}
        confirmDeleteGitId={null}
        hostInputRef={createRef<HTMLInputElement>()}
        tokenInputRef={createRef<HTMLInputElement>()}
        onChangeProvider={vi.fn()}
        onChangeHost={vi.fn()}
        onChangeLabel={vi.fn()}
        onChangeToken={vi.fn()}
        onChangeAllowlist={vi.fn()}
        onToggleShowToken={vi.fn()}
        onSubmitAdd={vi.fn()}
        onVerify={vi.fn()}
        onRequestDelete={onRequestDelete}
        onConfirmDelete={onConfirmDelete}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Delete Work GH" }));
    expect(onRequestDelete).toHaveBeenCalledWith("git_1");

    rerender(
      <GitTab
        accounts={[acc]}
        newProvider="github"
        newHost="https://github.com"
        newLabel=""
        newToken=""
        newAllowlist=""
        showToken={false}
        gitErrors={{}}
        addingGit={false}
        busyGitId={null}
        confirmDeleteGitId="git_1"
        hostInputRef={createRef<HTMLInputElement>()}
        tokenInputRef={createRef<HTMLInputElement>()}
        onChangeProvider={vi.fn()}
        onChangeHost={vi.fn()}
        onChangeLabel={vi.fn()}
        onChangeToken={vi.fn()}
        onChangeAllowlist={vi.fn()}
        onToggleShowToken={vi.fn()}
        onSubmitAdd={vi.fn()}
        onVerify={vi.fn()}
        onRequestDelete={onRequestDelete}
        onConfirmDelete={onConfirmDelete}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Confirm delete Work GH" }));
    expect(onConfirmDelete).toHaveBeenCalledWith(acc);
  });
});

describe("Wave 3C DaemonControls", () => {
  it("renders health warnings banner with canonical protocol health codes", () => {
    render(<HealthWarningsBanner warnings={["token-expiring-soon", "client-outdated", "clock-skew", "policy-stale"]} />);
    expect(screen.getByRole("alert", { name: "Agent health warnings" })).toBeInTheDocument();
    expect(screen.getByText("token-expiring-soon")).toBeInTheDocument();
    expect(screen.getByText("clock-skew")).toBeInTheDocument();
    expect(screen.getByText(/System clock skew exceeds 30s/)).toBeInTheDocument();
    expect(screen.getByText(/Local policy revision lags behind/)).toBeInTheDocument();
  });

  it("toggles pause/resume and triggers reload when daemon mode is active", () => {
    const onTogglePause = vi.fn();
    const onReload = vi.fn();
    render(
      <DaemonToolbarActions
        status={{
          version: "1.1.0",
          os: "linux",
          arch: "amd64",
          agent_id: "agt_1",
          agent_name: "dev-box",
          console_url: "https://console.example.com",
          paired: true,
          sandbox_tier: "bwrap",
          run_command_risk_tier: "B",
          config_path: "/tmp/agent.json",
          git_accounts_count: 0,
          daemon: true,
          state: "online",
          paused: false,
        }}
        busy={false}
        onTogglePause={onTogglePause}
        onReload={onReload}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Pause" }));
    expect(onTogglePause).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect(onReload).toHaveBeenCalledTimes(1);
  });

  it("handles ApprovalPromptModal allow/deny decisions", () => {
    const onDecide = vi.fn();
    render(
      <ApprovalPromptModal
        approval={{
          approval_id: "lapr_123",
          call_id: "call_1",
          tool: "run_command",
          rule_action: "exec",
          rule_target: "repo/*",
          summary: "allow run_command (exec repo/*)?",
          expires_at: "2026-12-22T12:00:00Z",
        }}
        busy={false}
        onDecide={onDecide}
      />,
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Allow once" }));
    expect(onDecide).toHaveBeenCalledWith("lapr_123", "allow");
    fireEvent.click(screen.getByRole("button", { name: "Deny" }));
    expect(onDecide).toHaveBeenCalledWith("lapr_123", "deny");
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onDecide).toHaveBeenCalledTimes(3);
    expect(onDecide).toHaveBeenLastCalledWith("lapr_123", "deny");
  });

  it("renders Startup on Login unchecked by default and toggles auto_start", () => {
    expect(normalizeConfigSnapshot(baseConfig)).toBe(
      normalizeConfigSnapshot({ ...baseConfig, auto_start: false }),
    );
    const onChangeCfg = vi.fn();
    render(
      <ResourcesTab
        cfg={baseConfig}
        logging={baseConfig.logging!}
        cfgErrors={{}}
        isDirty={false}
        saving={false}
        onChangeCfg={onChangeCfg}
        onClearError={vi.fn()}
        onDiscard={vi.fn()}
        onSave={vi.fn()}
      />,
    );
    const checkbox = screen.getByLabelText(/Start graft-agent automatically on login/i);
    expect(checkbox).not.toBeChecked();
    fireEvent.click(checkbox);
    expect(onChangeCfg).toHaveBeenCalledWith(expect.objectContaining({ auto_start: true }));
  });

  it("renders Restart Worker button when supervised and invokes role restart", () => {
    const onRestartWorker = vi.fn();
    render(
      <DaemonToolbarActions
        status={{
          version: "1.13.0",
          os: "linux",
          arch: "amd64",
          agent_id: "agt_1",
          agent_name: "dev-box",
          console_url: "https://console.example.com",
          paired: true,
          sandbox_tier: "linux_bwrap",
          run_command_risk_tier: "B",
          config_path: "/tmp/agent.json",
          git_accounts_count: 0,
          daemon: true,
          supervised: true,
          state: "online",
          paused: false,
        }}
        busy={false}
        onTogglePause={vi.fn()}
        onReload={vi.fn()}
        onRestartWorker={onRestartWorker}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Restart Worker" }));
    expect(onRestartWorker).toHaveBeenCalledWith("core");
  });

  it("renders DependencyHealthCard matrix and degraded count", () => {
    render(
      <DependencyHealthCard
        dependencies={{
          github: {
            status: "rate_limited",
            error_class: "rate_limited",
            consecutive_failures: 2,
            rate_limit_remain: 0,
            retry_after_ms: 5000,
            since: "2026-12-26T12:00:00Z",
          },
          "plugin:gdrive": {
            status: "ok",
            last_ok_at: "2026-12-26T12:05:00Z",
          },
        }}
      />,
    );
    expect(screen.getByText("Dependency Health Matrix")).toBeInTheDocument();
    expect(screen.getByText("1 degraded")).toBeInTheDocument();
    expect(screen.getByText("github")).toBeInTheDocument();
    expect(screen.getByText("plugin:gdrive")).toBeInTheDocument();
    expect(screen.getByText(/2 fail · quota 0 · retry 5\.00s/)).toBeInTheDocument();
  });

  it("renders LocalIncidentsCard timeline, repeat badges, and restart action", () => {
    const onRefresh = vi.fn();
    const onRestartWorker = vi.fn();
    render(
      <LocalIncidentsCard
        incidents={[
          {
            id: "inc_001",
            occurred_at: "2026-12-26T12:00:00Z",
            last_occurred_at: "2026-12-26T12:04:00Z",
            repeat_count: 3,
            source: "supervisor",
            kind: "crash",
            severity: "error",
            domain: "worker",
            error_class: "worker_crashed",
            summary_code: "worker_crashed",
          },
        ]}
        loading={false}
        canRestartWorker
        onRefresh={onRefresh}
        onRestartWorker={onRestartWorker}
      />,
    );
    expect(screen.getByText("Local Incidents Timeline (1)")).toBeInTheDocument();
    expect(screen.getByText("x3")).toBeInTheDocument();
    expect(screen.getByText("inc_001", { exact: false })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Restart Core Worker" }));
    expect(onRestartWorker).toHaveBeenCalledWith("core");
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(onRefresh).toHaveBeenCalledTimes(1);
  });

  it("renders OverviewTab WebRTC remote task viewing toggle and Disconnect Viewers action", () => {
    const onSaveConfig = vi.fn();
    const onChangeCfg = vi.fn();
    const onRejectRTCViewers = vi.fn();
    render(
      <OverviewTab
        status={{
          version: "1.15.0",
          os: "linux",
          arch: "amd64",
          agent_id: "agt_1",
          agent_name: "dev-box",
          console_url: "https://console.example.com",
          paired: true,
          sandbox_tier: "linux_bwrap",
          run_command_risk_tier: "A",
          config_path: "/tmp/agent.json",
          git_accounts_count: 1,
          active_rtc_viewers: 2,
          allow_remote_view: true,
        }}
        cfg={baseConfig}
        cfgErrors={{}}
        pairing={{ state: "idle" }}
        incidents={[]}
        incidentsLoading={false}
        incidentsError=""
        daemonBusy={false}
        restartingWorker={false}
        authBusy={false}
        refreshing={false}
        saving={false}
        copiedKey=""
        theme="system"
        palette="indigo"
        systemDark={false}
        onRefresh={vi.fn()}
        onRefreshIncidents={vi.fn()}
        onToggleDaemonPause={vi.fn()}
        onReloadDaemon={vi.fn()}
        onRestartWorker={vi.fn()}
        onCopy={vi.fn()}
        onNavigateTab={vi.fn()}
        onStartPair={vi.fn()}
        onPairAuthKey={vi.fn()}
        onCancelPair={vi.fn()}
        onOpenBrowser={vi.fn()}
        onConnectTunnel={vi.fn()}
        onDisconnectTunnel={vi.fn()}
        onRotateToken={vi.fn()}
        onLogout={vi.fn()}
        onChangeCfg={onChangeCfg}
        onClearCfgError={vi.fn()}
        onSaveConfig={onSaveConfig}
        onRejectRTCViewers={onRejectRTCViewers}
        onChangeTheme={vi.fn()}
        onChangePalette={vi.fn()}
      />,
    );
    expect(screen.getByText("WebRTC Remote Task Viewing")).toBeInTheDocument();
    expect(screen.getByText("2 active viewer(s)")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Disconnect Viewers" }));
    expect(onRejectRTCViewers).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByLabelText(/Allow direct P2P WebRTC remote task viewing/i));
    expect(onSaveConfig).toHaveBeenCalledWith(
      { ...baseConfig, allow_remote_view: false },
      "WebRTC remote task viewing disabled locally; active viewers disconnected.",
    );
  });
});
