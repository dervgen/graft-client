import { useCallback, useRef, useState } from "react";
import type React from "react";
import type { GitAccountSummary } from "../env";
import { errorMessage, validateHostURL } from "../types";

export interface UseGitAccountsOptions {
  onNotice: (next: { tone: "success" | "info" | "warn"; text: string }) => void;
  onError: (msg: string) => void;
  onReloadAll: () => Promise<void>;
}

export function useGitAccounts({ onNotice, onError, onReloadAll }: UseGitAccountsOptions) {
  const [newProvider, setNewProvider] = useState<"github" | "gitlab">("github");
  const [newHost, setNewHost] = useState("https://github.com");
  const [newLabel, setNewLabel] = useState("");
  const [newToken, setNewToken] = useState("");
  const [newAllowlist, setNewAllowlist] = useState("");
  const [showToken, setShowToken] = useState(false);
  const [gitErrors, setGitErrors] = useState<Record<string, string>>({});
  const [addingGit, setAddingGit] = useState(false);
  const [busyGitId, setBusyGitId] = useState<string | null>(null);
  const [confirmDeleteGitId, setConfirmDeleteGitId] = useState<string | null>(null);

  const hostInputRef = useRef<HTMLInputElement | null>(null);
  const tokenInputRef = useRef<HTMLInputElement | null>(null);

  const changeProvider = useCallback((p: "github" | "gitlab") => {
    setNewProvider(p);
    setNewHost(p === "gitlab" ? "https://gitlab.com" : "https://github.com");
    setGitErrors((prev) => {
      const n = { ...prev };
      delete n.host;
      return n;
    });
  }, []);

  const changeHost = useCallback((host: string) => {
    setGitErrors((prev) => {
      const n = { ...prev };
      delete n.host;
      return n;
    });
    setNewHost(host);
  }, []);

  const changeToken = useCallback((token: string) => {
    setGitErrors((prev) => {
      const n = { ...prev };
      delete n.token;
      return n;
    });
    setNewToken(token);
  }, []);

  const toggleShowToken = useCallback(() => {
    setShowToken((v) => !v);
  }, []);

  const addGitAccount = useCallback(
    async (ev: React.FormEvent) => {
      ev.preventDefault();
      const errs: Record<string, string> = {};
      const hostErr = validateHostURL(newHost);
      if (hostErr) errs.host = hostErr;
      if (!newToken.trim()) errs.token = "Personal Access Token is required.";
      if (Object.keys(errs).length > 0) {
        setGitErrors(errs);
        if (errs.host) hostInputRef.current?.focus();
        else if (errs.token) tokenInputRef.current?.focus();
        return;
      }

      setGitErrors({});
      onError("");
      setAddingGit(true);
      try {
        const allowlist = newAllowlist
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        await window.graftDesktop.addGitAccount({
          provider: newProvider,
          host: newHost.trim(),
          label:
            newLabel.trim() ||
            `${newProvider === "gitlab" ? "GitLab" : "GitHub"} (${new URL(newHost.trim()).hostname})`,
          token: newToken.trim(),
          repo_allowlist: allowlist,
        });
        setNewToken("");
        setNewLabel("");
        setNewAllowlist("");
        setShowToken(false);
        onNotice({ tone: "success", text: "Credential encrypted locally in git-hosts.enc." });
        await onReloadAll();
      } catch (err) {
        onError(errorMessage(err));
      } finally {
        setAddingGit(false);
      }
    },
    [newAllowlist, newHost, newLabel, newProvider, newToken, onError, onNotice, onReloadAll],
  );

  const handleVerifyGit = useCallback(
    async (acc: GitAccountSummary) => {
      setBusyGitId(acc.id);
      onError("");
      try {
        const updated = await window.graftDesktop.verifyGitAccount(acc.id);
        if (updated.status === "verified") {
          onNotice({
            tone: "success",
            text: `Verified ${acc.label}${updated.username ? ` (@${updated.username})` : ""}.`,
          });
        } else {
          onNotice({
            tone: "warn",
            text: `${acc.label} status: ${updated.status}${updated.last_error ? ` — ${updated.last_error}` : ""}`,
          });
        }
        await onReloadAll();
      } catch (err) {
        onError(errorMessage(err));
      } finally {
        setBusyGitId(null);
      }
    },
    [onError, onNotice, onReloadAll],
  );

  const handleDeleteGit = useCallback(
    async (acc: GitAccountSummary) => {
      setBusyGitId(acc.id);
      onError("");
      try {
        await window.graftDesktop.deleteGitAccount(acc.id);
        setConfirmDeleteGitId(null);
        onNotice({ tone: "info", text: `Deleted local credential "${acc.label}".` });
        await onReloadAll();
      } catch (err) {
        onError(errorMessage(err));
      } finally {
        setBusyGitId(null);
      }
    },
    [onError, onNotice, onReloadAll],
  );

  return {
    newProvider,
    newHost,
    newLabel,
    setNewLabel,
    newToken,
    newAllowlist,
    setNewAllowlist,
    showToken,
    gitErrors,
    addingGit,
    busyGitId,
    confirmDeleteGitId,
    setConfirmDeleteGitId,
    hostInputRef,
    tokenInputRef,
    changeProvider,
    changeHost,
    changeToken,
    toggleShowToken,
    addGitAccount,
    handleVerifyGit,
    handleDeleteGit,
  };
}
