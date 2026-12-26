import { Menu, nativeImage, Tray } from "electron";
import fs from "node:fs";
import path from "node:path";
import { callLocalAPI, getBridgeState, getConnectionSnapshot } from "./daemon-bridge";

export interface TrayCallbacks {
  showMainWindow: () => void;
  quitApp: () => void;
}

let tray: Tray | null = null;
let standalonePaired = false;
let standaloneTunnelState = "stopped";
let standaloneTunnelRunning = false;
let trayPollTimer: NodeJS.Timeout | null = null;
let callbacks: TrayCallbacks = {
  showMainWindow: () => undefined,
  quitApp: () => undefined,
};

export function resolveAssetPath(filename: string): string | undefined {
  const candidate = path.join(__dirname, "..", "assets", filename);
  return fs.existsSync(candidate) ? candidate : undefined;
}

export function resolveWindowIcon(): string | undefined {
  return resolveAssetPath(process.platform === "win32" ? "icon.ico" : "icon.png");
}

function resolveTrayImage(): Electron.NativeImage | undefined {
  if (process.platform === "darwin") {
    const templatePath = resolveAssetPath("tray-template.png");
    if (templatePath) {
      const img = nativeImage.createFromPath(templatePath);
      if (!img.isEmpty()) {
        img.setTemplateImage(true);
        return img;
      }
    }
  }
  const primary = process.platform === "win32" ? "icon.ico" : "tray-color.png";
  const fallback = process.platform === "win32" ? "tray-color.png" : "icon.png";
  const iconPath = resolveAssetPath(primary) ?? resolveAssetPath(fallback);
  if (!iconPath) return undefined;
  const img = nativeImage.createFromPath(iconPath);
  return img.isEmpty() ? undefined : img;
}

function formatStandaloneTrayState(state: string): string {
  switch (state) {
    case "stopped":
      return "Disconnected";
    case "auth_required":
      return "Auth required";
    case "quota_exceeded":
      return "Quota exceeded";
    case "error":
      return "Error";
    case "online":
      return "Online";
    case "connecting":
    case "starting":
      return "Connecting";
    default:
      return state || "Disconnected";
  }
}

export function stopStandaloneTrayPoll(): void {
  if (trayPollTimer) {
    clearInterval(trayPollTimer);
    trayPollTimer = null;
  }
}

export function resetStandaloneTrayState(): void {
  stopStandaloneTrayPoll();
  standalonePaired = false;
  standaloneTunnelState = "stopped";
  standaloneTunnelRunning = false;
}

export async function refreshStandaloneTrayState(): Promise<void> {
  const st = getBridgeState();
  const conn = getConnectionSnapshot();
  if (st.daemonMode || !st.agentRunning || !conn.baseURL || !conn.token) return;
  try {
    const resp = (await callLocalAPI("GET", "/local/v1/status")) as {
      paired?: boolean;
      tunnel_state?: string;
      tunnel_running?: boolean;
    };
    standalonePaired = Boolean(resp?.paired);
    standaloneTunnelState = typeof resp?.tunnel_state === "string" ? resp.tunnel_state : "stopped";
    standaloneTunnelRunning = Boolean(resp?.tunnel_running);
    updateTrayMenu();
  } catch {
    // Keep last known tray state during transient errors.
  }
}

export function startStandaloneTrayPoll(): void {
  stopStandaloneTrayPoll();
  void refreshStandaloneTrayState();
  trayPollTimer = setInterval(() => {
    void refreshStandaloneTrayState();
  }, 5000);
}

export function hasTray(): boolean {
  return tray !== null;
}

export function destroyTray(): void {
  if (tray) {
    tray.destroy();
    tray = null;
  }
}

export function updateTrayMenu(): void {
  if (!tray) return;
  const st = getBridgeState();
  const baseLabel = !st.agentRunning
    ? "graft-agent · Stopped"
    : st.daemonMode
      ? `graft-agent · ${st.daemonPaused ? "Paused" : st.daemonState}${st.pendingApprovalCount > 0 ? ` (${st.pendingApprovalCount} approval)` : ""}`
      : !standalonePaired
        ? "graft-agent · Unpaired"
        : `graft-agent · ${formatStandaloneTrayState(standaloneTunnelState)}`;
  tray.setToolTip(baseLabel);
  const items: Electron.MenuItemConstructorOptions[] = [
    { label: baseLabel, enabled: false },
    { type: "separator" },
    { label: "Open Local Settings", click: () => callbacks.showMainWindow() },
  ];
  if (st.daemonMode && st.agentRunning) {
    items.push(
      {
        label: st.daemonPaused ? "Resume Remote Calls" : "Pause Remote Calls",
        click: () => {
          void callLocalAPI("POST", st.daemonPaused ? "/local/v1/up" : "/local/v1/down").catch(() => undefined);
        },
      },
      {
        label: "Reload Config",
        click: () => {
          void callLocalAPI("POST", "/local/v1/reload").catch(() => undefined);
        },
      },
    );
  } else if (st.agentRunning && standalonePaired) {
    items.push({
      label: standaloneTunnelRunning ? "Disconnect Tunnel" : "Connect Tunnel",
      click: () => {
        void callLocalAPI("POST", standaloneTunnelRunning ? "/local/v1/tunnel/stop" : "/local/v1/tunnel/start")
          .then(() => refreshStandaloneTrayState())
          .catch(() => undefined);
      },
    });
  }
  items.push(
    { type: "separator" },
    {
      label: "Quit graft-agent",
      click: () => callbacks.quitApp(),
    },
  );
  tray.setContextMenu(Menu.buildFromTemplate(items));
}

export function createTray(nextCallbacks: TrayCallbacks): void {
  callbacks = nextCallbacks;
  if (tray) return;
  const image = resolveTrayImage();
  if (!image) return;
  tray = new Tray(image);
  updateTrayMenu();
  if (process.platform !== "darwin") {
    tray.on("click", () => callbacks.showMainWindow());
    tray.on("double-click", () => callbacks.showMainWindow());
  }
}
