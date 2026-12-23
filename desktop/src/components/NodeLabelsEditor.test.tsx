import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { AgentStatus } from "../types";
import { MAX_NODE_LABELS, NODE_LABEL_ROLE_PREFIX, NodeLabelsEditor } from "./NodeLabelsEditor";

const baseStatus: AgentStatus = {
  version: "1.7.1",
  os: "linux",
  arch: "amd64",
  agent_id: "agt_0123456789ab",
  agent_name: "win-4090-gpu",
  console_url: "https://graft.example.com",
  paired: true,
  sandbox_tier: "linux_bwrap",
  run_command_risk_tier: "A",
  config_path: "/home/dev/.graft-agent/agent.json",
  git_accounts_count: 1,
  hardware_summary: {
    cpu_cores: 16,
    memory_gb: 64,
    gpu: true,
    gpu_vendor: "nvidia",
    gpu_model: "NVIDIA RTX 4090",
    vram_mb: 24576,
  },
  effective_labels: {
    "graft.somlab.top/os": "linux",
    "graft.somlab.top/arch": "amd64",
    "graft.somlab.top/sandbox": "linux_bwrap",
    "graft.somlab.top/gpu": "true",
    "graft.somlab.top/gpu-vendor": "nvidia",
    "graft.somlab.top/gpu-model": "nvidia-rtx-4090",
  },
};

describe("NodeLabelsEditor", () => {
  it("toggles light-dev role preset with clear guidance and submits Save Labels", () => {
    const onChange = vi.fn();
    const onSave = vi.fn();
    render(
      <NodeLabelsEditor
        nodeLabels={{}}
        status={baseStatus}
        saving={false}
        onChange={onChange}
        onSave={onSave}
      />,
    );

    expect(
      screen.getByText(/Recommended for low-spec machines: read\/write\/review\/PR\/merge OK/i),
    ).toBeInTheDocument();

    const lightDevBox = screen.getByLabelText(/light-dev/i);
    fireEvent.click(lightDevBox);
    expect(onChange).toHaveBeenCalledWith({ [`${NODE_LABEL_ROLE_PREFIX}light-dev`]: "true" });

    fireEvent.click(screen.getByRole("button", { name: "Save Labels" }));
    expect(onSave).toHaveBeenCalledTimes(1);
  });

  it("adds and removes valid custom K8s labels", () => {
    const onChange = vi.fn();
    const { rerender } = render(
      <NodeLabelsEditor
        nodeLabels={{}}
        status={baseStatus}
        saving={false}
        onChange={onChange}
        onSave={vi.fn()}
      />,
    );

    fireEvent.change(screen.getByLabelText("Label Key"), { target: { value: "team" } });
    fireEvent.change(screen.getByLabelText("Label Value"), { target: { value: "rendering" } });
    fireEvent.click(screen.getByRole("button", { name: "Add Label" }));
    expect(onChange).toHaveBeenCalledWith({ team: "rendering" });

    rerender(
      <NodeLabelsEditor
        nodeLabels={{ team: "rendering" }}
        status={baseStatus}
        saving={false}
        onChange={onChange}
        onSave={vi.fn()}
      />,
    );
    expect(screen.getByText("team=rendering")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Remove label team" }));
    expect(onChange).toHaveBeenLastCalledWith({});
  });

  it("rejects forged tag:* security tags, read-only system probe keys, and >32 labels", () => {
    const onChange = vi.fn();
    const { rerender } = render(
      <NodeLabelsEditor
        nodeLabels={{}}
        status={baseStatus}
        saving={false}
        onChange={onChange}
        onSave={vi.fn()}
      />,
    );

    // Reject tag:*
    fireEvent.change(screen.getByLabelText("Label Key"), { target: { value: "tag:prod" } });
    fireEvent.change(screen.getByLabelText("Label Value"), { target: { value: "true" } });
    fireEvent.click(screen.getByRole("button", { name: "Add Label" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/tag:\*/i);
    expect(onChange).not.toHaveBeenCalled();

    // Reject read-only system key
    fireEvent.change(screen.getByLabelText("Label Key"), { target: { value: "graft.somlab.top/os" } });
    fireEvent.change(screen.getByLabelText("Label Value"), { target: { value: "darwin" } });
    fireEvent.click(screen.getByRole("button", { name: "Add Label" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/Read-only system probe key/i);
    expect(onChange).not.toHaveBeenCalled();

    // Reject exceeding MAX_NODE_LABELS
    const full: Record<string, string> = {};
    for (let i = 0; i < MAX_NODE_LABELS; i += 1) {
      full[`k${i}`] = "v";
    }
    rerender(
      <NodeLabelsEditor
        nodeLabels={full}
        status={baseStatus}
        saving={false}
        onChange={onChange}
        onSave={vi.fn()}
      />,
    );
    fireEvent.change(screen.getByLabelText("Label Key"), { target: { value: "extra" } });
    fireEvent.change(screen.getByLabelText("Label Value"), { target: { value: "one" } });
    fireEvent.click(screen.getByRole("button", { name: "Add Label" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/Maximum 32 labels reached/i);
    expect(onChange).not.toHaveBeenCalled();
  });

  it("displays read-only hardware profile and graft.somlab.top/* system labels", () => {
    render(
      <NodeLabelsEditor
        nodeLabels={{}}
        status={baseStatus}
        saving={false}
        onChange={vi.fn()}
        onSave={vi.fn()}
      />,
    );
    expect(screen.getByText("16 logical")).toBeInTheDocument();
    expect(screen.getByText("64 GB")).toBeInTheDocument();
    expect(screen.getByText("nvidia NVIDIA RTX 4090 (24576 MB VRAM)")).toBeInTheDocument();
    expect(screen.getByText("graft.somlab.top/os=linux")).toBeInTheDocument();
    expect(screen.getByText("graft.somlab.top/gpu-model=nvidia-rtx-4090")).toBeInTheDocument();
  });
});
