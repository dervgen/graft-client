import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { AgentStatus } from "../types";
import { ConnectionAuthCard } from "./ConnectionAuthCard";

const baseStatus: AgentStatus = {
  version: "1.2.0",
  os: "windows",
  arch: "amd64",
  agent_id: "",
  agent_name: "dev-laptop",
  console_url: "https://graft.example.com",
  paired: false,
  sandbox_tier: "unsandboxed_trusted",
  run_command_risk_tier: "C",
  config_path: "C:/cfg/agent.json",
  git_accounts_count: 0,
  tunnel_state: "stopped",
  tunnel_running: false,
};

function makeProps(overrides: Partial<Parameters<typeof ConnectionAuthCard>[0]> = {}) {
  return {
    status: baseStatus,
    consoleURL: "https://graft.example.com",
    agentName: "dev-laptop",
    pairing: { state: "idle" as const },
    busy: false,
    copiedKey: "",
    onCopy: vi.fn(),
    onStartPair: vi.fn(),
    onPairAuthKey: vi.fn(),
    onCancelPair: vi.fn(),
    onOpenBrowser: vi.fn(),
    onConnect: vi.fn(),
    onDisconnect: vi.fn(),
    onRotateToken: vi.fn(),
    onLogout: vi.fn(),
    ...overrides,
  };
}

describe("ConnectionAuthCard", () => {
  it("starts device code pairing and submits/clears pre-auth key", () => {
    const props = makeProps();
    render(<ConnectionAuthCard {...props} />);
    fireEvent.click(screen.getByRole("button", { name: "Sign in with Browser" }));
    expect(props.onStartPair).toHaveBeenCalledTimes(1);

    const keyInput = screen.getByLabelText("Pre-auth Key") as HTMLInputElement;
    fireEvent.change(keyInput, { target: { value: "gkey1_sample_value" } });
    fireEvent.click(screen.getByRole("button", { name: "Pair with Key" }));
    expect(props.onPairAuthKey).toHaveBeenCalledWith("gkey1_sample_value", false);
    expect(keyInput.value).toBe("");
  });

  it("renders pending pairing code actions and blocks unsafe browser URLs", () => {
    const props = makeProps({
      pairing: {
        state: "pending",
        user_code: "GRFT-2345",
        verification_uri: "https://graft.example.com/console/pair?code=GRFT-2345",
        expires_at: new Date(Date.now() + 120_000).toISOString(),
      },
    });
    const { rerender } = render(<ConnectionAuthCard {...props} />);
    expect(screen.getByText("GRFT-2345")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Copy Code" }));
    expect(props.onCopy).toHaveBeenCalledWith("pairing code", "GRFT-2345");
    fireEvent.click(screen.getByRole("button", { name: /Open in Browser/ }));
    expect(props.onOpenBrowser).toHaveBeenCalledWith("https://graft.example.com/console/pair?code=GRFT-2345");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(props.onCancelPair).toHaveBeenCalledTimes(1);

    rerender(
      <ConnectionAuthCard
        {...makeProps({
          pairing: {
            state: "pending",
            user_code: "GRFT-2345",
            verification_uri: "javascript:alert(1)",
          },
        })}
      />,
    );
    expect(screen.queryByRole("button", { name: /Open in Browser/ })).not.toBeInTheDocument();
  });

  it("shows Connect, Rotate, confirmed Sign Out, and Re-pair on auth_required", () => {
    const props = makeProps({
      status: {
        ...baseStatus,
        paired: true,
        agent_id: "agt_0123456789ab",
        tunnel_state: "auth_required",
        tunnel_error: "HTTP 401: revoked",
      },
    });
    render(<ConnectionAuthCard {...props} />);
    expect(screen.getByText("Auth required")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Re-pair Device" }));
    expect(props.onStartPair).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    expect(props.onConnect).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Rotate Token" }));
    expect(props.onRotateToken).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Sign Out" }));
    expect(props.onLogout).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm Sign Out" }));
    expect(props.onLogout).toHaveBeenCalledTimes(1);
  });

  it("keeps pending pairing code visible during re-pair when already paired and shows daemon last_error", () => {
    const props = makeProps({
      status: {
        ...baseStatus,
        daemon: true,
        paired: true,
        agent_id: "agt_daemon_01",
        state: "quota_exceeded",
        last_error: "HTTP 402: session limit reached",
      },
      pairing: {
        state: "pending",
        user_code: "RPAR-9876",
        verification_uri: "https://graft.example.com/console/pair?code=RPAR-9876",
        expires_at: new Date(Date.now() + 90_000).toISOString(),
      },
    });
    render(<ConnectionAuthCard {...props} />);
    expect(screen.getByText(/HTTP 402: session limit reached/)).toBeInTheDocument();
    expect(screen.getByText("RPAR-9876")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Open in Browser/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();
  });
});
