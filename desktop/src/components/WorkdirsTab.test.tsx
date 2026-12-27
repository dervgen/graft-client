import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { StorageCapabilitiesResponse, WorkdirSummary } from "../env";
import { WorkdirsTab } from "./WorkdirsTab";

const sampleCaps: StorageCapabilitiesResponse = {
  sandbox_root: "/home/dev/.graft-agent/sandbox",
  disk_free_bytes: 24 * 1024 * 1024 * 1024,
  capabilities: {
    default_backend: "reflink_shared",
    reflink_supported: true,
    bwrap_overlay_supported: false,
    bwrap_overlay_error: "kernel overlay unavailable",
    probe_duration_ms: 4,
  },
};

const sampleWorkdirs: WorkdirSummary[] = [
  {
    id: "wd_0123456789ab",
    purpose: "rfc-0030-playbooks",
    mode: "exec",
    pinned: true,
    created_at: "2026-12-26T10:00:00Z",
    last_used_at: "2026-12-26T11:00:00Z",
    disk_bytes: 15 * 1024 * 1024,
    ro_mounts: [
      {
        alias: "graft-common",
        repo: "dervgen/graft-common",
        pinned_head_sha: "3a1fccf99887766",
        root: "/sandbox/snaps/common",
      },
    ],
    worktrees: [
      {
        id: "wt_abcdef012345",
        workdir_id: "wd_0123456789ab",
        alias: "graft-client",
        repo: "dervgen/graft-client",
        branch: "feat/plan-0037",
        base_sha: "8773a3b11223344",
        backend: "reflink_shared",
        root: "/sandbox/workdirs/wd_0123456789ab/repos/graft-client",
        pr_number: 128,
        pr_state: "open",
        created_at: "2026-12-26T10:01:00Z",
        status: {
          dirty: true,
          dirty_files: 3,
          unpushed_commits: 1,
          disk_bytes: 15 * 1024 * 1024,
        },
      },
    ],
  },
];

describe("WorkdirsTab", () => {
  it("renders storage capabilities, workdirs, worktrees, backend/dirty badges, and disk usage", () => {
    render(
      <WorkdirsTab
        workdirs={sampleWorkdirs}
        storageCaps={sampleCaps}
        loading={false}
        busyKey={null}
        pruning={false}
        error=""
        lastPruneResult={null}
        onRefresh={vi.fn()}
        onDeleteWorkdir={vi.fn(async () => undefined)}
        onDeleteWorktree={vi.fn(async () => undefined)}
        onPrune={vi.fn(async () => undefined)}
      />,
    );

    expect(screen.getByText("Storage Capabilities Probe")).toBeInTheDocument();
    expect(screen.getByText("default: reflink_shared")).toBeInTheDocument();
    expect(screen.getByText("24.0 GiB")).toBeInTheDocument();
    expect(screen.getByText("kernel overlay unavailable")).toBeInTheDocument();

    expect(screen.getByText("wd_0123456789ab")).toBeInTheDocument();
    expect(screen.getByText("rfc-0030-playbooks")).toBeInTheDocument();
    expect(screen.getByText("pinned")).toBeInTheDocument();
    expect(screen.getByText("graft-client")).toBeInTheDocument();
    expect(screen.getByText("feat/plan-0037")).toBeInTheDocument();
    expect(screen.getByText("3 dirty, 1 unpushed")).toBeInTheDocument();
    expect(screen.getByText("PR #128 (open)")).toBeInTheDocument();
    expect(screen.getByText("RO: graft-common@3a1fccf9")).toBeInTheDocument();
  });

  it("handles prune preview, prune apply, worktree removal, and force workdir delete", () => {
    const onPrune = vi.fn(async () => undefined);
    const onDeleteWorkdir = vi.fn(async () => undefined);
    const onDeleteWorktree = vi.fn(async () => undefined);

    render(
      <WorkdirsTab
        workdirs={sampleWorkdirs}
        storageCaps={sampleCaps}
        loading={false}
        busyKey={null}
        pruning={false}
        error=""
        lastPruneResult={{
          dry_run: true,
          removed_workdirs: ["wd_old"],
          pruned_snapshots: [{ repo: "demo", sha: "deadbeef" }],
          reclaimed_bytes: 2 * 1024 * 1024,
        }}
        onRefresh={vi.fn()}
        onDeleteWorkdir={onDeleteWorkdir}
        onDeleteWorktree={onDeleteWorktree}
        onPrune={onPrune}
      />,
    );

    expect(screen.getByText(/Dry-run preview: 1 workdir\(s\), 1 snapshot\(s\), 2\.00 MiB reclaimed/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Prune scope"), { target: { value: "merged" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview (Dry Run)" }));
    expect(onPrune).toHaveBeenCalledWith("merged", true);

    fireEvent.click(screen.getByRole("button", { name: "Prune Now" }));
    expect(onPrune).toHaveBeenCalledWith("merged", false);

    // Worktree remove with Force toggle.
    fireEvent.click(screen.getByRole("button", { name: "Remove worktree graft-client" }));
    fireEvent.click(screen.getByLabelText("Force"));
    fireEvent.click(screen.getByRole("button", { name: "Confirm Remove" }));
    expect(onDeleteWorktree).toHaveBeenCalledWith("wd_0123456789ab", "graft-client", {
      force: true,
      keep_branch: false,
    });

    // Workdir delete with Force toggle.
    fireEvent.click(screen.getByRole("button", { name: "Delete workdir wd_0123456789ab" }));
    fireEvent.click(screen.getByLabelText("Force"));
    fireEvent.click(screen.getByRole("button", { name: "Confirm Delete" }));
    expect(onDeleteWorkdir).toHaveBeenCalledWith("wd_0123456789ab", {
      force: true,
      keep_branches: false,
    });
  });

  it("renders empty state and error banner cleanly", () => {
    render(
      <WorkdirsTab
        workdirs={[]}
        storageCaps={null}
        loading={false}
        busyKey={null}
        pruning={false}
        error="sandbox disk low"
        lastPruneResult={null}
        onRefresh={vi.fn()}
        onDeleteWorkdir={vi.fn(async () => undefined)}
        onDeleteWorktree={vi.fn(async () => undefined)}
        onPrune={vi.fn(async () => undefined)}
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("sandbox disk low");
    expect(screen.getByText("No active sandbox workdirs")).toBeInTheDocument();
  });

  it("renders sandbox capacity, auto-GC cleanup controls, and managed workspace actions", () => {
    const onCleanupSandbox = vi.fn(async () => undefined);
    const onDeleteSandboxWorkspace = vi.fn(async () => undefined);
    const onPinSandboxWorkspace = vi.fn(async () => undefined);
    const onExtendSandboxTTL = vi.fn(async () => undefined);
    const onPurgeSandboxTrash = vi.fn(async () => undefined);

    render(
      <WorkdirsTab
        workdirs={[]}
        storageCaps={sampleCaps}
        sandboxStatus={{
          limits: {
            max_workspaces: 128,
            max_workdirs: 128,
            workspace_ttl_hours: 24,
            workspace_idle_ttl_hours: 12,
            auto_gc_interval_minutes: 10,
            auto_cleanup_merged_pr: true,
          },
          workspaces_active: 14,
          workspaces_sessions: 4,
          workspaces_baselines: 10,
          workspaces_expired: 1,
          workspaces_merged: 2,
          workspaces_pinned: 1,
          workdirs_active: 0,
          workdirs_expired: 0,
          orphaned_dir_count: 1,
          trash_file_count: 2,
          workspace_utilization_pct: 10.9,
          workdir_utilization_pct: 0,
          workspaces_bytes: 500 * 1024 * 1024,
          sandbox_bytes: 0,
          trash_bytes: 64 * 1024,
          disk_free_bytes: 24 * 1024 * 1024 * 1024,
          soft_disk_free_bytes: 10 * 1024 * 1024 * 1024,
          hard_disk_free_bytes: 2 * 1024 * 1024 * 1024,
        }}
        sandboxWorkspaces={[
          {
            id: "ws_sess001",
            kind: "session",
            repo: "dervgen/graft-client",
            branch: "feat/sandbox-gc",
            mode: "exec",
            pr_number: 42,
            pr_state: "merged",
            pinned: false,
            expired: false,
            idle_hours: 1.5,
            created_at: "2026-12-27T08:00:00Z",
            last_used_at: "2026-12-27T09:00:00Z",
          },
          {
            id: "ws_base001",
            kind: "baseline",
            repo: "dervgen/graft-common",
            immutable: true,
            created_at: "2026-12-26T08:00:00Z",
            last_used_at: "2026-12-27T08:00:00Z",
          },
        ]}
        loading={false}
        busyKey={null}
        pruning={false}
        error=""
        lastPruneResult={null}
        onRefresh={vi.fn()}
        onDeleteWorkdir={vi.fn(async () => undefined)}
        onDeleteWorktree={vi.fn(async () => undefined)}
        onPrune={vi.fn(async () => undefined)}
        onCleanupSandbox={onCleanupSandbox}
        onDeleteSandboxWorkspace={onDeleteSandboxWorkspace}
        onPinSandboxWorkspace={onPinSandboxWorkspace}
        onExtendSandboxTTL={onExtendSandboxTTL}
        onPurgeSandboxTrash={onPurgeSandboxTrash}
      />,
    );

    expect(screen.getByText("Sandbox Capacity & Auto-GC")).toBeInTheDocument();
    expect(screen.getByText("14 / 128 workspaces (11%)")).toBeInTheDocument();
    expect(screen.getByText("ws_sess001")).toBeInTheDocument();
    expect(screen.getByText("PR #42 (merged)")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Sandbox cleanup scope"), { target: { value: "merged" } });
    fireEvent.click(screen.getByLabelText("Check remote PR"));
    fireEvent.click(screen.getByRole("button", { name: "Preview Cleanup" }));
    expect(onCleanupSandbox).toHaveBeenCalledWith({ scope: "merged", check_remote_pr: true, dry_run: true });

    fireEvent.click(screen.getByRole("button", { name: "Clean Sandbox" }));
    expect(onCleanupSandbox).toHaveBeenCalledWith({ scope: "merged", check_remote_pr: true, dry_run: false });

    fireEvent.click(screen.getByRole("button", { name: "Purge Trash (2)" }));
    expect(onPurgeSandboxTrash).toHaveBeenCalledWith(false);

    fireEvent.click(screen.getByRole("button", { name: "Pin workspace ws_sess001" }));
    expect(onPinSandboxWorkspace).toHaveBeenCalledWith("ws_sess001", true);

    fireEvent.click(screen.getByRole("button", { name: "Extend TTL for workspace ws_sess001" }));
    expect(onExtendSandboxTTL).toHaveBeenCalledWith("ws_sess001", 24);

    fireEvent.click(screen.getByRole("button", { name: "Delete workspace ws_sess001" }));
    fireEvent.click(screen.getByLabelText("Force"));
    fireEvent.click(screen.getByRole("button", { name: "Confirm Delete" }));
    expect(onDeleteSandboxWorkspace).toHaveBeenCalledWith("ws_sess001", { force: true, keep_branches: false });
  });
});
