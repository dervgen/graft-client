// Pure security validation helpers for Electron main process (kept free of
// runtime Electron imports so they can be verified directly in unit tests).

const WIN_NAMED_PIPE_RE = /^\\\\\.\\pipe\\[A-Za-z0-9._-]+$/;

export function parseLoopbackOrigin(addr: string): string | null {
  const trimmed = addr.trim();
  if (
    !trimmed ||
    /\s/.test(trimmed) ||
    trimmed.includes("@") ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("?") ||
    trimmed.includes("#")
  ) {
    return null;
  }
  const m = trimmed.match(/^(\[[^\]]+\]|[^:]+):([0-9]{1,5})$/);
  if (!m) return null;
  const port = Number(m[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const rawHost = m[1].replace(/^\[|\]$/g, "").toLowerCase();
  // Reject alternate IPv4 literals (hex/octal/decimal/shorthand) while allowing
  // canonical 127.0.0.1, localhost, and IPv6 loopback.
  if (rawHost !== "127.0.0.1" && rawHost !== "localhost") {
    try {
      const u = new URL(`http://${trimmed}`);
      if (u.username || u.password || u.pathname !== "/" || u.search || u.hash) return null;
      const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
      if (host !== "::1") return null;
      return u.origin;
    } catch {
      return null;
    }
  }
  try {
    const u = new URL(`http://${trimmed}`);
    if (u.username || u.password || u.pathname !== "/" || u.search || u.hash) return null;
    return u.origin;
  } catch {
    return null;
  }
}

export function isLoopbackHost(addr: string): boolean {
  return parseLoopbackOrigin(addr) !== null;
}

export function isSafeExternalURL(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null;
  }
  try {
    const u = new URL(trimmed);
    if (u.username || u.password || u.hash) return null;
    if (u.protocol === "https:") return u.toString();
    if (u.protocol === "http:") {
      const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
      if (host === "localhost" || host === "127.0.0.1" || host === "::1") return u.toString();
    }
    return null;
  } catch {
    return null;
  }
}

// resolveSafeDevServerURL strictly disables VITE_DEV_SERVER_URL in packaged builds
// and requires a canonical loopback HTTP origin (http://localhost|127.0.0.1|[::1]:port) in dev.
export function resolveSafeDevServerURL(raw: string | undefined, isPackaged: boolean): string | null {
  if (isPackaged || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null;
  }
  const rawAuthority = trimmed.match(/^http:\/\/([^/?#]+)/i);
  if (!rawAuthority) return null;
  const origin = parseLoopbackOrigin(rawAuthority[1]);
  if (!origin) return null;
  try {
    const u = new URL(trimmed);
    if (u.protocol !== "http:") return null;
    if (u.username || u.password || u.search || u.hash) return null;
    if (!u.port || u.origin !== origin) return null;
    return `${origin}${u.pathname === "/" ? "/" : u.pathname}`;
  } catch {
    return null;
  }
}

// isAllowedIPCSenderURL ensures renderer IPC calls originate only from the packaged
// local file:// bundle or the explicitly validated loopback dev server origin.
export function isAllowedIPCSenderURL(senderURL: string | undefined, allowedDevOrigin: string | null): boolean {
  if (typeof senderURL !== "string" || !senderURL.trim()) return false;
  try {
    const u = new URL(senderURL);
    if (u.protocol === "file:") return true;
    if (allowedDevOrigin && u.origin === allowedDevOrigin) return true;
    return false;
  } catch {
    return false;
  }
}

// isValidDaemonSocketPath validates platform-specific local IPC socket endpoints:
// Windows Named Pipes (\\.\pipe\<name>) on win32, and absolute paths on POSIX.
export function isValidDaemonSocketPath(socketPath: string | undefined, platform: NodeJS.Platform): boolean {
  if (typeof socketPath !== "string") return false;
  const trimmed = socketPath.trim();
  if (!trimmed || trimmed.includes("\0")) return false;
  if (platform === "win32") {
    return WIN_NAMED_PIPE_RE.test(trimmed);
  }
  return trimmed.startsWith("/") && !trimmed.includes("..");
}

const VALID_WORKDIR_ID_RE = /^wd_[A-Za-z0-9_-]{1,64}$/;
const VALID_SANDBOX_WORKSPACE_ID_RE = /^(?:ws_[A-Za-z0-9_-]{1,64}|gl_[A-Za-z0-9_-]{1,64}|wd_[A-Za-z0-9_-]{1,64}|[a-z0-9][a-z0-9_-]{1,31})$/;
const VALID_WORKTREE_ALIAS_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const VALID_PRUNE_SCOPES = new Set(["expired", "merged", "clean", "all"]);
const VALID_SANDBOX_CLEANUP_SCOPES = new Set(["auto", "expired", "merged", "idle", "clean", "orphans", "all", "explicit"]);

export type ValidPruneScope = "expired" | "merged" | "clean" | "all";
export type ValidSandboxCleanupScope = "auto" | "expired" | "merged" | "idle" | "clean" | "orphans" | "all" | "explicit";

// validateWorkdirID validates an RFC-0026 workdir identifier (`wd_...`) before IPC routing.
export function validateWorkdirID(id: unknown): string {
  if (typeof id !== "string") {
    throw new Error("Invalid workdir id: expected non-empty wd_ string");
  }
  const clean = id.trim();
  if (!VALID_WORKDIR_ID_RE.test(clean)) {
    throw new Error("Invalid workdir id: expected non-empty wd_ identifier");
  }
  return clean;
}

// validateSandboxWorkspaceID validates a workspace or workdir identifier (`ws_*`, `gl_*`, `wd_*`, or alias).
export function validateSandboxWorkspaceID(id: unknown): string {
  if (typeof id !== "string") {
    throw new Error("Invalid workspace id: expected non-empty string");
  }
  const clean = id.trim();
  if (!VALID_SANDBOX_WORKSPACE_ID_RE.test(clean) || clean.includes("..")) {
    throw new Error("Invalid workspace id: expected ws_, gl_, wd_, or lowercase slug identifier");
  }
  return clean;
}

// validateWorktreeAlias validates a worktree mount alias before IPC routing.
export function validateWorktreeAlias(alias: unknown): string {
  if (typeof alias !== "string") {
    throw new Error("Invalid worktree alias: expected non-empty string");
  }
  const clean = alias.trim();
  if (!VALID_WORKTREE_ALIAS_RE.test(clean) || clean === "." || clean === ".." || clean.includes("..")) {
    throw new Error("Invalid worktree alias: contains disallowed characters or path traversal");
  }
  return clean;
}

// validatePruneScope validates an optional workdir prune scope (`expired|merged|clean|all`).
export function validatePruneScope(scope: unknown): ValidPruneScope | undefined {
  if (scope === undefined || scope === null || scope === "") {
    return undefined;
  }
  if (typeof scope !== "string") {
    throw new Error("Invalid prune scope: expected expired, merged, clean, or all");
  }
  const clean = scope.trim();
  if (!VALID_PRUNE_SCOPES.has(clean)) {
    throw new Error(`Invalid prune scope: expected expired, merged, clean, or all (got ${clean})`);
  }
  return clean as ValidPruneScope;
}

// validateSandboxCleanupScope validates an optional sandbox cleanup scope.
export function validateSandboxCleanupScope(scope: unknown): ValidSandboxCleanupScope | undefined {
  if (scope === undefined || scope === null || scope === "") {
    return undefined;
  }
  if (typeof scope !== "string") {
    throw new Error("Invalid sandbox cleanup scope: expected auto, expired, merged, idle, clean, orphans, all, or explicit");
  }
  const clean = scope.trim();
  if (!VALID_SANDBOX_CLEANUP_SCOPES.has(clean)) {
    throw new Error(
      `Invalid sandbox cleanup scope: expected auto, expired, merged, idle, clean, orphans, all, or explicit (got ${clean})`,
    );
  }
  return clean as ValidSandboxCleanupScope;
}
