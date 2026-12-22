import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { ConfigProposal } from "../env";
import { ProposalsTab } from "./ProposalsTab";

const sampleProposal: ConfigProposal = {
  id: "cfgp_ui_1234",
  user_id: "usr_1",
  agent_id: "agt_1",
  base_revision: 3,
  patch: { resources: { max_memory_mb: 8192 } },
  diff: [
    {
      path: "resources.max_memory_mb",
      before: 2048,
      after: 8192,
      classification: "expand",
      tier: 2,
      restart_required: true,
    },
  ],
  risk_tier: 2,
  reason: "increase memory for build",
  status: "pending",
  expires_at: "2026-12-22T15:00:00Z",
  created_at: "2026-12-22T14:45:00Z",
  approve_url: "https://console.example.com/console/proposals/cfgp_ui_1234",
};

describe("ProposalsTab", () => {
  it("renders proposal diff, opens browser URL, and requires operator token for inline approval", async () => {
    const onOpenBrowser = vi.fn();
    const onDecideInline = vi.fn().mockResolvedValue(undefined);
    const onRefresh = vi.fn();
    const onToggleShowAll = vi.fn();

    render(
      <ProposalsTab
        proposals={[sampleProposal]}
        paired={true}
        showAll={false}
        loading={false}
        busyId={null}
        error=""
        onToggleShowAll={onToggleShowAll}
        onRefresh={onRefresh}
        onOpenBrowser={onOpenBrowser}
        onDecideInline={onDecideInline}
      />,
    );

    expect(screen.getByText("cfgp_ui_1234")).toBeInTheDocument();
    expect(screen.getByText("resources.max_memory_mb")).toBeInTheDocument();
    expect(screen.getByText("restart")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Open Approval Page/i }));
    expect(onOpenBrowser).toHaveBeenCalledWith(sampleProposal.approve_url);

    fireEvent.click(screen.getByRole("button", { name: /Inline Token/i }));
    fireEvent.click(screen.getByRole("button", { name: /^Approve$/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/operator bearer token/i);
    expect(onDecideInline).not.toHaveBeenCalled();

    const input = screen.getByLabelText(/Transient Operator Bearer Token/i);
    fireEvent.change(input, { target: { value: "op_tok_once" } });
    fireEvent.click(screen.getByRole("button", { name: /^Approve$/i }));
    await waitFor(() => {
      expect(onDecideInline).toHaveBeenCalledWith("cfgp_ui_1234", "approve", "op_tok_once");
    });
  });

  it("renders empty state cleanly", () => {
    render(
      <ProposalsTab
        proposals={[]}
        paired={true}
        showAll={false}
        loading={false}
        busyId={null}
        error=""
        onToggleShowAll={vi.fn()}
        onRefresh={vi.fn()}
        onOpenBrowser={vi.fn()}
        onDecideInline={vi.fn().mockResolvedValue(undefined)}
      />,
    );
    expect(screen.getByText("No pending config proposals.")).toBeInTheDocument();
  });
});
