import { useCallback, useEffect, useRef, useState } from "react";
import type {
  AgentIncident,
  ConfigProposal,
  LocalPluginSummary,
  PluginPresetSummary,
  PruneWorkdirsResult,
  StorageCapabilitiesResponse,
  WorkdirSummary,
} from "../env";
import type { PruneScope } from "../components/WorkdirsTab";
import { errorMessage, type Tab } from "../types";

export interface UseWorkdirsAndPluginsOptions {
  tab: Tab;
  paired: boolean;
  onNotice: (next: { tone: "success" | "info" | "warn"; text: string }) => void;
}

export function useWorkdirsAndPlugins({ tab, paired, onNotice }: UseWorkdirsAndPluginsOptions) {
  const [incidents, setIncidents] = useState<AgentIncident[]>([]);
  const [incidentsLoading, setIncidentsLoading] = useState(false);
  const [incidentsError, setIncidentsError] = useState("");

  const [workdirs, setWorkdirs] = useState<WorkdirSummary[]>([]);
  const [storageCaps, setStorageCaps] = useState<StorageCapabilitiesResponse | null>(null);
  const [workdirsLoading, setWorkdirsLoading] = useState(false);
  const [workdirsBusyKey, setWorkdirsBusyKey] = useState<string | null>(null);
  const [workdirsPruning, setWorkdirsPruning] = useState(false);
  const [workdirsError, setWorkdirsError] = useState("");
  const [lastPruneResult, setLastPruneResult] = useState<PruneWorkdirsResult | null>(null);

  const [proposals, setProposals] = useState<ConfigProposal[]>([]);
  const [proposalsShowAll, setProposalsShowAll] = useState(false);
  const [proposalsLoading, setProposalsLoading] = useState(false);
  const [proposalsBusyId, setProposalsBusyId] = useState<string | null>(null);
  const [proposalsError, setProposalsError] = useState("");

  const [plugins, setPlugins] = useState<LocalPluginSummary[]>([]);
  const [pluginCatalog, setPluginCatalog] = useState<PluginPresetSummary[]>([]);
  const [pluginsLoading, setPluginsLoading] = useState(false);
  const [pluginsBusyId, setPluginsBusyId] = useState<string | null>(null);
  const [pluginsError, setPluginsError] = useState("");

  const loadIncidents = useCallback(async () => {
    if (!window.graftDesktop?.listIncidents) return;
    setIncidentsLoading(true);
    setIncidentsError("");
    try {
      const res = await window.graftDesktop.listIncidents(30);
      setIncidents(res.incidents ?? []);
    } catch (err) {
      setIncidentsError(errorMessage(err));
    } finally {
      setIncidentsLoading(false);
    }
  }, []);

  const loadWorkdirs = useCallback(async () => {
    if (!window.graftDesktop?.listWorkdirs || !window.graftDesktop?.getStorageCapabilities) return;
    setWorkdirsLoading(true);
    setWorkdirsError("");
    try {
      const [wdRes, capRes] = await Promise.all([
        window.graftDesktop.listWorkdirs(true),
        window.graftDesktop.getStorageCapabilities(),
      ]);
      setWorkdirs(wdRes.workdirs ?? []);
      setStorageCaps(capRes);
    } catch (err) {
      setWorkdirsError(errorMessage(err));
    } finally {
      setWorkdirsLoading(false);
    }
  }, []);

  const loadProposals = useCallback(
    async (showAllOverride?: boolean) => {
      if (!window.graftDesktop?.listConfigProposals) return;
      const includeAll = showAllOverride ?? proposalsShowAll;
      setProposalsLoading(true);
      setProposalsError("");
      try {
        const res = await window.graftDesktop.listConfigProposals(includeAll ? undefined : "pending");
        setProposals(res.proposals ?? []);
      } catch (err) {
        setProposalsError(errorMessage(err));
      } finally {
        setProposalsLoading(false);
      }
    },
    [proposalsShowAll],
  );

  const loadPlugins = useCallback(async () => {
    if (!window.graftDesktop?.listPlugins) return;
    setPluginsLoading(true);
    setPluginsError("");
    try {
      const res = await window.graftDesktop.listPlugins();
      setPlugins(res.plugins ?? []);
      setPluginCatalog(res.catalog ?? []);
    } catch (err) {
      setPluginsError(errorMessage(err));
    } finally {
      setPluginsLoading(false);
    }
  }, []);

  const workdirsFetchedRef = useRef(false);
  useEffect(() => {
    if (!workdirsFetchedRef.current || tab === "workdirs") {
      workdirsFetchedRef.current = true;
      void loadWorkdirs();
    }
  }, [tab, loadWorkdirs]);

  const incidentsFetchedRef = useRef(false);
  useEffect(() => {
    if (!incidentsFetchedRef.current || tab === "overview") {
      incidentsFetchedRef.current = true;
      void loadIncidents();
    }
  }, [tab, loadIncidents]);

  const proposalsFetchedRef = useRef(false);
  useEffect(() => {
    if (!paired) {
      proposalsFetchedRef.current = false;
      return;
    }
    if (!proposalsFetchedRef.current || tab === "proposals") {
      proposalsFetchedRef.current = true;
      void loadProposals();
    }
  }, [paired, tab, loadProposals]);

  const pluginsFetchedRef = useRef(false);
  useEffect(() => {
    if (!pluginsFetchedRef.current || tab === "plugins") {
      pluginsFetchedRef.current = true;
      void loadPlugins();
    }
  }, [tab, loadPlugins]);

  const handleDeleteWorkdir = useCallback(
    async (id: string, opts: { force: boolean; keep_branches: boolean }) => {
      if (!window.graftDesktop?.deleteWorkdir) return;
      setWorkdirsBusyKey(`wd:${id}`);
      setWorkdirsError("");
      try {
        await window.graftDesktop.deleteWorkdir(id, opts);
        onNotice({ tone: "info", text: `Deleted sandbox workdir ${id}.` });
        await loadWorkdirs();
      } catch (err) {
        setWorkdirsError(errorMessage(err));
      } finally {
        setWorkdirsBusyKey(null);
      }
    },
    [loadWorkdirs, onNotice],
  );

  const handleDeleteWorktree = useCallback(
    async (workdirId: string, alias: string, opts: { force: boolean; keep_branch: boolean }) => {
      if (!window.graftDesktop?.deleteWorktree) return;
      setWorkdirsBusyKey(`wt:${workdirId}:${alias}`);
      setWorkdirsError("");
      try {
        await window.graftDesktop.deleteWorktree(workdirId, alias, opts);
        onNotice({ tone: "info", text: `Removed worktree "${alias}" from ${workdirId}.` });
        await loadWorkdirs();
      } catch (err) {
        setWorkdirsError(errorMessage(err));
      } finally {
        setWorkdirsBusyKey(null);
      }
    },
    [loadWorkdirs, onNotice],
  );

  const handlePruneWorkdirs = useCallback(
    async (scope: PruneScope, dryRun: boolean) => {
      if (!window.graftDesktop?.pruneWorkdirs) return;
      setWorkdirsPruning(true);
      setWorkdirsError("");
      try {
        const res = await window.graftDesktop.pruneWorkdirs({ scope, dry_run: dryRun });
        setLastPruneResult(res);
        onNotice({
          tone: dryRun ? "info" : "success",
          text: dryRun
            ? `Prune preview (${scope}): ${(res.removed_workdirs ?? []).length} workdir(s) eligible.`
            : `Pruned (${scope}): ${(res.removed_workdirs ?? []).length} workdir(s) reclaimed.`,
        });
        await loadWorkdirs();
      } catch (err) {
        setWorkdirsError(errorMessage(err));
      } finally {
        setWorkdirsPruning(false);
      }
    },
    [loadWorkdirs, onNotice],
  );

  const handleAddPluginPreset = useCallback(
    async (id: string, authMode?: string) => {
      if (!window.graftDesktop?.addPluginPreset) return;
      setPluginsBusyId(id);
      setPluginsError("");
      try {
        await window.graftDesktop.addPluginPreset(id, authMode ? { auth_mode: authMode } : undefined);
        onNotice({ tone: "success", text: `Added MCP plugin preset "${id}" (disabled by default).` });
        await loadPlugins();
      } catch (err) {
        setPluginsError(errorMessage(err));
      } finally {
        setPluginsBusyId(null);
      }
    },
    [loadPlugins, onNotice],
  );

  const handleTogglePlugin = useCallback(
    async (id: string, enabled: boolean) => {
      if (!window.graftDesktop?.togglePlugin) return;
      setPluginsBusyId(id);
      setPluginsError("");
      try {
        await window.graftDesktop.togglePlugin(id, enabled);
        onNotice({ tone: "success", text: `Plugin "${id}" ${enabled ? "enabled" : "disabled"}.` });
        await loadPlugins();
      } catch (err) {
        setPluginsError(errorMessage(err));
      } finally {
        setPluginsBusyId(null);
      }
    },
    [loadPlugins, onNotice],
  );

  const handleLoginPluginOAuth = useCallback(
    async (id: string) => {
      if (!window.graftDesktop?.loginPluginOAuth) return;
      setPluginsBusyId(id);
      setPluginsError("");
      try {
        await window.graftDesktop.loginPluginOAuth(id);
        onNotice({ tone: "success", text: `OAuth 2.1 login completed for "${id}".` });
        await loadPlugins();
      } catch (err) {
        setPluginsError(errorMessage(err));
      } finally {
        setPluginsBusyId(null);
      }
    },
    [loadPlugins, onNotice],
  );

  const handleLogoutPluginOAuth = useCallback(
    async (id: string) => {
      if (!window.graftDesktop?.logoutPluginOAuth) return;
      setPluginsBusyId(id);
      setPluginsError("");
      try {
        await window.graftDesktop.logoutPluginOAuth(id);
        onNotice({ tone: "info", text: `Removed local OAuth tokens for "${id}".` });
        await loadPlugins();
      } catch (err) {
        setPluginsError(errorMessage(err));
      } finally {
        setPluginsBusyId(null);
      }
    },
    [loadPlugins, onNotice],
  );

  const handleRemovePlugin = useCallback(
    async (id: string) => {
      if (!window.graftDesktop?.removePlugin) return;
      setPluginsBusyId(id);
      setPluginsError("");
      try {
        await window.graftDesktop.removePlugin(id);
        onNotice({ tone: "info", text: `Removed MCP plugin "${id}".` });
        await loadPlugins();
      } catch (err) {
        setPluginsError(errorMessage(err));
      } finally {
        setPluginsBusyId(null);
      }
    },
    [loadPlugins, onNotice],
  );

  const handleDecideConfigProposal = useCallback(
    async (id: string, decision: "approve" | "reject", operatorToken: string) => {
      if (!window.graftDesktop?.decideConfigProposal) return;
      setProposalsBusyId(id);
      try {
        const res = await window.graftDesktop.decideConfigProposal(id, decision, operatorToken);
        onNotice({ tone: "success", text: `Proposal ${res.id} marked ${res.status}.` });
        await loadProposals();
      } finally {
        setProposalsBusyId(null);
      }
    },
    [loadProposals, onNotice],
  );

  return {
    incidents,
    incidentsLoading,
    incidentsError,
    loadIncidents,
    workdirs,
    storageCaps,
    workdirsLoading,
    workdirsBusyKey,
    workdirsPruning,
    workdirsError,
    lastPruneResult,
    loadWorkdirs,
    handleDeleteWorkdir,
    handleDeleteWorktree,
    handlePruneWorkdirs,
    proposals,
    proposalsShowAll,
    setProposalsShowAll,
    proposalsLoading,
    proposalsBusyId,
    proposalsError,
    loadProposals,
    handleDecideConfigProposal,
    plugins,
    pluginCatalog,
    pluginsLoading,
    pluginsBusyId,
    pluginsError,
    loadPlugins,
    handleAddPluginPreset,
    handleTogglePlugin,
    handleLoginPluginOAuth,
    handleLogoutPluginOAuth,
    handleRemovePlugin,
  };
}
