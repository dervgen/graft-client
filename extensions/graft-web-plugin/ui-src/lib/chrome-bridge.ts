// Strongly-typed Chrome MV3 runtime, Port, and storage bridge for Side Panel & Workbench UI.
// Zero external framework dependencies so unit tests and offline sandboxes can exercise it directly.

export type PermissionMode = "review" | "ask" | "auto" | "turbo";

export interface RuntimePortLike {
  readonly name: string;
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: {
    addListener(fn: (msg: unknown) => void): void;
    removeListener(fn: (msg: unknown) => void): void;
  };
  onDisconnect: {
    addListener(fn: () => void): void;
    removeListener(fn: () => void): void;
  };
}

export interface StorageChangeLike {
  oldValue?: unknown;
  newValue?: unknown;
}

export interface ChromeRuntimeLike {
  sendMessage<TRes = unknown>(message: unknown): Promise<TRes>;
  connect(info: { name: string }): RuntimePortLike;
  lastError?: { message?: string } | undefined;
}

export interface ChromeStorageAreaLike {
  get(keys?: string | string[] | Record<string, unknown> | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
}

export interface ChromeStorageLike {
  local: ChromeStorageAreaLike;
  onChanged: {
    addListener(fn: (changes: Record<string, StorageChangeLike>, areaName: string) => void): void;
    removeListener(fn: (changes: Record<string, StorageChangeLike>, areaName: string) => void): void;
  };
}

export interface ChromeAPILike {
  runtime: ChromeRuntimeLike;
  storage: ChromeStorageLike;
}

export type BridgeRequest =
  | { type: "GET_CONSOLE_STATUS" }
  | { type: "SET_CONV_MODE"; convId: string; mode: PermissionMode }
  | { type: "CONSOLE_APPROVAL_DECISION"; approvalId: string; decision: "allow" | "deny" }
  | { type: "CONSOLE_KILL_CALL"; callId: string }
  | { type: "WORKBENCH_SYNC_TAB"; tabId: number }
  | { type: "WORKBENCH_FOCUS_TAB"; tabId: number };

export interface BridgeResponse {
  ok: boolean;
  error?: string;
  data?: Record<string, unknown>;
}

export interface ChromeBridge {
  send<TRes extends BridgeResponse = BridgeResponse>(req: BridgeRequest): Promise<TRes>;
  connectPort(name: string): RuntimePortLike;
  readStorage<T extends Record<string, unknown>>(keys: readonly string[]): Promise<Partial<T>>;
  writeStorage(items: Record<string, unknown>): Promise<void>;
  subscribeStorage(
    allowedKeys: ReadonlySet<string>,
    onRelevantChange: (changedKeys: string[], changes: Record<string, StorageChangeLike>) => void,
  ): () => void;
}

function resolveDefaultChrome(): ChromeAPILike {
  const g = globalThis as { chrome?: ChromeAPILike };
  if (!g.chrome || !g.chrome.runtime || !g.chrome.storage) {
    throw new Error("chrome MV3 runtime/storage API is unavailable in this environment");
  }
  return g.chrome;
}

export function createChromeBridge(api?: ChromeAPILike): ChromeBridge {
  const chromeAPI = api ?? resolveDefaultChrome();

  return {
    async send<TRes extends BridgeResponse = BridgeResponse>(req: BridgeRequest): Promise<TRes> {
      const res = await chromeAPI.runtime.sendMessage<TRes>(req);
      if (!res || typeof res !== "object") {
        throw new Error(`empty runtime response for ${req.type}`);
      }
      return res;
    },

    connectPort(name: string): RuntimePortLike {
      const trimmed = name.trim();
      if (!trimmed) {
        throw new Error("port name is required");
      }
      return chromeAPI.runtime.connect({ name: trimmed });
    },

    async readStorage<T extends Record<string, unknown>>(keys: readonly string[]): Promise<Partial<T>> {
      const raw = await chromeAPI.storage.local.get([...keys]);
      return raw as Partial<T>;
    },

    async writeStorage(items: Record<string, unknown>): Promise<void> {
      await chromeAPI.storage.local.set(items);
    },

    subscribeStorage(
      allowedKeys: ReadonlySet<string>,
      onRelevantChange: (changedKeys: string[], changes: Record<string, StorageChangeLike>) => void,
    ): () => void {
      const handler = (changes: Record<string, StorageChangeLike>, areaName: string): void => {
        if (areaName !== "local") return;
        const matched = Object.keys(changes).filter((k) => allowedKeys.has(k));
        if (matched.length === 0) return;
        onRelevantChange(matched, changes);
      };
      chromeAPI.storage.onChanged.addListener(handler);
      return () => {
        chromeAPI.storage.onChanged.removeListener(handler);
      };
    },
  };
}
