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
});
