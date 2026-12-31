import type React from "react";
import type {
  AgentConfig,
  GitAccountSummary,
  LoggingConfig,
  PairingSnapshot,
  ProjectConfig,
} from "../env";
import type { useActivityData } from "../hooks/useActivityData";
import type { useAgentSessionActions } from "../hooks/useAgentSessionActions";
import type { useGitAccounts } from "../hooks/useGitAccounts";
import type { useWorkdirsAndPlugins } from "../hooks/useWorkdirsAndPlugins";
import type { AgentStatus, ColorPalette, Tab, ThemePreference } from "../types";
import { ActivityTab } from "./ActivityTab";
import { DirectoriesTab } from "./DirectoriesTab";
import { GitTab } from "./GitTab";
import { OverviewTab } from "./OverviewTab";
import { PluginsTab } from "./PluginsTab";
import { ProposalsTab } from "./ProposalsTab";
import { ResourcesTab } from "./ResourcesTab";
import { WorkdirsTab } from "./WorkdirsTab";

export interface AppTabRouterProps {
  tab: Tab;
  status: AgentStatus | null;
  cfg: AgentConfig | null;
  cfgErrors: Record<string, string>;
  pairing: PairingSnapshot;
  accounts: GitAccountSummary[];
  logging: LoggingConfig;
  isDirty: boolean;
  refreshing: boolean;
  saving: boolean;
  copiedKey: string;
  theme: ThemePreference;
  palette: ColorPalette;
  systemDark: boolean;
  activity: ReturnType<typeof useActivityData>;
  wp: ReturnType<typeof useWorkdirsAndPlugins>;
  git: ReturnType<typeof useGitAccounts>;
  actions: ReturnType<typeof useAgentSessionActions>;
  onRefreshOverview: () => void;
  onCopy: (key: string, value: string) => void;
  onSwitchTab: (next: Tab) => void;
  onChangeCfg: React.Dispatch<React.SetStateAction<AgentConfig | null>>;
  onClearCfgError: (key: string) => void;
  onSaveConfig: (next: AgentConfig, successText?: string) => void;
  onDiscardChanges: () => void;
  onAddAllowedRoot: () => void;
  onAddProject: () => void;
  onUpdateProject: (idx: number, patch: Partial<ProjectConfig>) => void;
  onChangeTheme: (next: ThemePreference) => void;
  onChangePalette: (next: ColorPalette) => void;
}

export function AppTabRouter({
  tab,
  status,
  cfg,
  cfgErrors,
  pairing,
  accounts,
  logging,
  isDirty,
  refreshing,
  saving,
  copiedKey,
  theme,
  palette,
  systemDark,
  activity,
  wp,
  git,
  actions,
  onRefreshOverview,
  onCopy,
  onSwitchTab,
  onChangeCfg,
  onClearCfgError,
  onSaveConfig,
  onDiscardChanges,
  onAddAllowedRoot,
  onAddProject,
  onUpdateProject,
  onChangeTheme,
  onChangePalette,
}: AppTabRouterProps): React.JSX.Element | null {
  switch (tab) {
    case "overview":
      if (!status || !cfg) return null;
      return (
        <OverviewTab
          status={status}
          cfg={cfg}
          cfgErrors={cfgErrors}
          pairing={pairing}
          incidents={wp.incidents}
          incidentsLoading={wp.incidentsLoading}
          incidentsError={wp.incidentsError}
          daemonBusy={actions.daemonBusy}
          restartingWorker={actions.restartingWorker}
          authBusy={actions.authBusy}
          refreshing={refreshing}
          saving={saving}
          copiedKey={copiedKey}
          theme={theme}
          palette={palette}
          systemDark={systemDark}
          onRefresh={onRefreshOverview}
          onRefreshIncidents={() => void wp.loadIncidents()}
          onToggleDaemonPause={() => void actions.handleToggleDaemonPause()}
          onReloadDaemon={() => void actions.handleReloadDaemon()}
          onRestartWorker={(role) => void actions.handleRestartWorker(role)}
          onCopy={onCopy}
          onNavigateTab={(nextTab, nextActView) => {
            if (nextActView) activity.setActivityView(nextActView);
            onSwitchTab(nextTab);
          }}
          onStartPair={() => void actions.handleStartPair()}
          onPairAuthKey={(key, eph) => void actions.handlePairAuthKey(key, eph)}
          onCancelPair={() => void actions.handleCancelPair()}
          onOpenBrowser={(u) => void actions.handleOpenExternal(u)}
          onConnectTunnel={() => void actions.handleConnectTunnel()}
          onDisconnectTunnel={() => void actions.handleDisconnectTunnel()}
          onRotateToken={() => void actions.handleRotateToken()}
          onLogout={() => void actions.handleLogout()}
          onChangeCfg={onChangeCfg}
          onClearCfgError={onClearCfgError}
          onSaveConfig={onSaveConfig}
          onRejectRTCViewers={
            window.graftDesktop?.rejectRTCViewers ? () => void actions.handleRejectRTCViewers() : undefined
          }
          rtcBusy={actions.rtcBusy}
          onChangeTheme={onChangeTheme}
          onChangePalette={onChangePalette}
        />
      );

    case "workdirs":
      return (
        <WorkdirsTab
          workdirs={wp.workdirs}
          storageCaps={wp.storageCaps}
          sandboxStatus={wp.sandboxStatus}
          sandboxWorkspaces={wp.sandboxWorkspaces}
          lastSandboxCleanup={wp.lastSandboxCleanup}
          loading={wp.workdirsLoading}
          busyKey={wp.workdirsBusyKey}
          pruning={wp.workdirsPruning}
          error={wp.workdirsError}
          lastPruneResult={wp.lastPruneResult}
          onRefresh={() => void wp.loadWorkdirs()}
          onDeleteWorkdir={wp.handleDeleteWorkdir}
          onDeleteWorktree={wp.handleDeleteWorktree}
          onPrune={wp.handlePruneWorkdirs}
          onCleanupSandbox={wp.handleCleanupSandbox}
          onDeleteSandboxWorkspace={wp.handleDeleteSandboxWorkspace}
          onPinSandboxWorkspace={wp.handlePinSandboxWorkspace}
          onExtendSandboxTTL={wp.handleExtendSandboxTTL}
          onPurgeSandboxTrash={wp.handlePurgeSandboxTrash}
        />
      );

    case "activity":
      return (
        <ActivityTab
          activityView={activity.activityView}
          operations={activity.operations}
          opsTotal={activity.opsTotal}
          opsPath={activity.opsPath}
          sessions={activity.sessions}
          sessionsTotal={activity.sessionsTotal}
          commands={activity.commands}
          commandsTotal={activity.commandsTotal}
          fileAccesses={activity.fileAccesses}
          filesTotal={activity.filesTotal}
          pullRequests={activity.pullRequests}
          prsTotal={activity.prsTotal}
          opsQuery={activity.opsQuery}
          opsStatus={activity.opsStatus}
          expandedOpId={activity.expandedOpId}
          confirmClearOps={activity.confirmClearOps}
          clearingOps={activity.clearingOps}
          logs={activity.logs}
          logsTotal={activity.logsTotal}
          logsPath={activity.logsPath}
          logLevel={activity.logLevel}
          logQuery={activity.logQuery}
          confirmClearLogs={activity.confirmClearLogs}
          clearingLogs={activity.clearingLogs}
          autoRefresh={activity.autoRefresh}
          lastActivityAt={activity.lastActivityAt}
          loadingActivity={activity.loadingActivity}
          onChangeAutoRefresh={activity.setAutoRefresh}
          onRefresh={() => void activity.loadActivity()}
          onSelectActivityView={activity.selectActivityView}
          onChangeOpsQuery={activity.setOpsQuery}
          onChangeOpsStatus={activity.setOpsStatus}
          onToggleExpandOp={activity.setExpandedOpId}
          onSetConfirmClearOps={activity.setConfirmClearOps}
          onConfirmClearOps={() => void activity.clearOperations()}
          onChangeLogQuery={activity.setLogQuery}
          onChangeLogLevel={activity.setLogLevel}
          onSetConfirmClearLogs={activity.setConfirmClearLogs}
          onConfirmClearLogs={() => void activity.clearLogs()}
        />
      );

    case "resources":
      if (!cfg) return null;
      return (
        <ResourcesTab
          cfg={cfg}
          logging={logging}
          cfgErrors={cfgErrors}
          isDirty={isDirty}
          saving={saving}
          onChangeCfg={onChangeCfg}
          onClearError={onClearCfgError}
          onDiscard={onDiscardChanges}
          onSave={onSaveConfig}
        />
      );

    case "directories":
      if (!cfg) return null;
      return (
        <DirectoriesTab
          cfg={cfg}
          isDirty={isDirty}
          saving={saving}
          onChangeCfg={onChangeCfg}
          onDiscard={onDiscardChanges}
          onSave={onSaveConfig}
          onAddAllowedRoot={onAddAllowedRoot}
          onAddProject={onAddProject}
          onUpdateProject={onUpdateProject}
        />
      );

    case "proposals":
      return (
        <ProposalsTab
          proposals={wp.proposals}
          paired={Boolean(status?.paired)}
          showAll={wp.proposalsShowAll}
          loading={wp.proposalsLoading}
          busyId={wp.proposalsBusyId}
          error={wp.proposalsError}
          onToggleShowAll={(next) => {
            wp.setProposalsShowAll(next);
            void wp.loadProposals(next);
          }}
          onRefresh={() => void wp.loadProposals()}
          onOpenBrowser={(url) => void window.graftDesktop?.openExternalURL?.(url)}
          onDecideInline={wp.handleDecideConfigProposal}
        />
      );

    case "plugins":
      return (
        <PluginsTab
          plugins={wp.plugins}
          catalog={wp.pluginCatalog}
          loading={wp.pluginsLoading}
          busyId={wp.pluginsBusyId}
          error={wp.pluginsError}
          onRefresh={() => void wp.loadPlugins()}
          onAddPreset={wp.handleAddPluginPreset}
          onTogglePlugin={wp.handleTogglePlugin}
          onLoginOAuth={wp.handleLoginPluginOAuth}
          onLogoutOAuth={wp.handleLogoutPluginOAuth}
          onRemovePlugin={wp.handleRemovePlugin}
        />
      );

    case "git":
      return (
        <GitTab
          accounts={accounts}
          newProvider={git.newProvider}
          newHost={git.newHost}
          newLabel={git.newLabel}
          newToken={git.newToken}
          newAllowlist={git.newAllowlist}
          showToken={git.showToken}
          gitErrors={git.gitErrors}
          addingGit={git.addingGit}
          busyGitId={git.busyGitId}
          confirmDeleteGitId={git.confirmDeleteGitId}
          hostInputRef={git.hostInputRef}
          tokenInputRef={git.tokenInputRef}
          onChangeProvider={git.changeProvider}
          onChangeHost={git.changeHost}
          onChangeLabel={git.setNewLabel}
          onChangeToken={git.changeToken}
          onChangeAllowlist={git.setNewAllowlist}
          onToggleShowToken={git.toggleShowToken}
          onSubmitAdd={(e) => void git.addGitAccount(e)}
          onVerify={(acc) => void git.handleVerifyGit(acc)}
          onRequestDelete={git.setConfirmDeleteGitId}
          onConfirmDelete={(acc) => void git.handleDeleteGit(acc)}
        />
      );
  }
}
