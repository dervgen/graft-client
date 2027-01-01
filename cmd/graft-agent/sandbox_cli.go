package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

func openCLISandboxManager(cfgPath string) (*agent.SandboxManager, error) {
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, fmt.Errorf("data_dir is empty in config %q", cfgPath)
	}
	stateDir := filepath.Join(cfg.DataDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	reg, err := workspace.NewPersistentRegistry(filepath.Join(stateDir, "workspaces.json"))
	if err != nil {
		return nil, err
	}
	layout, err := agent.EnsureSandboxLayout(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	snaps, err := agent.NewHeadSnapshotStore(layout)
	if err != nil {
		return nil, err
	}
	caps := agent.ProbeStorageCapabilities(layout.Root)
	wdMgr, err := agent.NewWorkdirManager(layout, snaps, caps)
	if err != nil {
		return nil, err
	}
	wdMgr.SetLimits(cfg.Resources.EffectiveMaxWorkdirs(), cfg.Resources.EffectiveWorkspaceTTL())
	mgr := agent.NewSandboxManager(cfg.DataDir, reg, wdMgr, layout, caps, cfg.Resources, nil)
	mgr.SetApplyLimitsHandler(func(nextRes agent.ResourceConfig) (agent.ResourceConfig, error) {
		curCfg, lErr := agent.LoadConfig(cfgPath)
		if lErr != nil {
			return agent.ResourceConfig{}, lErr
		}
		curCfg.Resources.MaxWorkspaces = nextRes.MaxWorkspaces
		curCfg.Resources.MaxWorkdirs = nextRes.MaxWorkdirs
		curCfg.Resources.WorkspaceTTLHours = nextRes.WorkspaceTTLHours
		curCfg.Resources.WorkspaceIdleTTLHours = nextRes.WorkspaceIdleTTLHours
		curCfg.Resources.AutoGCIntervalMinutes = nextRes.AutoGCIntervalMinutes
		curCfg.Resources.AutoCleanupMergedPR = nextRes.AutoCleanupMergedPR
		if vErr := agent.ValidateConfig(curCfg); vErr != nil {
			return agent.ResourceConfig{}, vErr
		}
		if sErr := agent.SaveConfig(cfgPath, curCfg); sErr != nil {
			return agent.ResourceConfig{}, sErr
		}
		return curCfg.Resources, nil
	})
	return mgr, nil
}

// tryCallDaemonSandboxAPI routes a sandbox CLI request through the live daemon's LocalAPI
// when a daemon is reachable, ensuring shared running-task checks and zero-restart hot-reload.
// Returns (rawJSON, true, nil) when served by daemon, (nil, false, nil) when daemon is offline.
func tryCallDaemonSandboxAPI(cfgPath, method, path string, body any) ([]byte, bool, error) {
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil || strings.TrimSpace(cfg.DataDir) == "" {
		return nil, false, nil
	}
	info, err := agent.ReadDaemonRuntimeInfo(filepath.Join(cfg.DataDir, "state"))
	if err != nil {
		return nil, false, nil
	}
	var (
		client   *http.Client
		endpoint string
		authHdr  string
	)
	if info.Addr != "" && info.Token != "" {
		client = &http.Client{Timeout: 30 * time.Second}
		endpoint = "http://" + info.Addr + path
		authHdr = "Bearer " + info.Token
	} else if info.Socket != "" {
		dialer := &net.Dialer{Timeout: 3 * time.Second}
		client = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, "unix", info.Socket)
				},
			},
		}
		endpoint = "http://localhost" + path
	} else {
		return nil, false, nil
	}

	var reqBody io.Reader
	if body != nil {
		raw, mErr := json.Marshal(body)
		if mErr != nil {
			return nil, true, mErr
		}
		reqBody = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, endpoint, reqBody)
	if err != nil {
		return nil, true, err
	}
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		// Daemon socket/port is stale or unreachable; fall back cleanly to offline direct mode.
		return nil, false, nil
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(respBytes, &apiErr) == nil && (apiErr.Message != "" || apiErr.Error != "") {
			msg := apiErr.Message
			if msg == "" {
				msg = apiErr.Error
			}
			return nil, true, fmt.Errorf("daemon sandbox API (%d): %s", resp.StatusCode, msg)
		}
		return nil, true, fmt.Errorf("daemon sandbox API returned HTTP %d", resp.StatusCode)
	}
	return respBytes, true, nil
}

func printSandboxJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func cmdSandbox(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: graft-agent sandbox <status|list|cleanup|delete|pin|unpin|extend-ttl|limits|trash> [flags]")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "status":
		return cmdSandboxStatus(rest)
	case "list", "ls":
		return cmdSandboxList(rest)
	case "cleanup", "prune", "gc":
		return cmdSandboxCleanup(rest)
	case "delete", "rm":
		return cmdSandboxDelete(rest)
	case "pin":
		return cmdSandboxPin(rest, true)
	case "unpin":
		return cmdSandboxPin(rest, false)
	case "extend-ttl":
		return cmdSandboxExtendTTL(rest)
	case "limits":
		return cmdSandboxLimits(rest)
	case "trash":
		return cmdSandboxTrash(rest)
	default:
		return fmt.Errorf("unknown sandbox subcommand %q (expected status, list, cleanup, delete, pin, unpin, extend-ttl, limits, or trash)", sub)
	}
}

func cmdSandboxStatus(args []string) error {
	fs := flag.NewFlagSet("sandbox status", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var status agent.SandboxStatusResult
	if raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodGet, "/local/v1/sandbox/status", nil); err != nil {
		return err
	} else if ok {
		if *asJSON {
			_, _ = os.Stdout.Write(raw)
			if len(raw) == 0 || raw[len(raw)-1] != '\n' {
				fmt.Println()
			}
			return nil
		}
		if uErr := json.Unmarshal(raw, &status); uErr != nil {
			return uErr
		}
	} else {
		mgr, err := openCLISandboxManager(*cfgPath)
		if err != nil {
			return err
		}
		resAny, err := mgr.Status(context.Background())
		if err != nil {
			return err
		}
		var ok bool
		status, ok = resAny.(agent.SandboxStatusResult)
		if !ok {
			return fmt.Errorf("unexpected status payload type %T", resAny)
		}
		if *asJSON {
			return printSandboxJSON(status)
		}
	}
	fmt.Printf("Workspaces:   %d / %d active (%.1f%%) — baselines=%d sessions=%d expired=%d merged=%d pinned=%d\n",
		status.WorkspacesActive, status.Limits.MaxWorkspaces, status.WorkspaceUtilization,
		status.WorkspacesBaselines, status.WorkspacesSessions, status.WorkspacesExpired, status.WorkspacesMerged, status.WorkspacesPinned)
	fmt.Printf("Workdirs:     %d / %d active (%.1f%%) — expired=%d\n",
		status.WorkdirsActive, status.Limits.MaxWorkdirs, status.WorkdirUtilization, status.WorkdirsExpired)
	fmt.Printf("Disk usage:   workspaces=%dB  sandbox=%dB  trash=%dB (%d files)  orphans=%d  free=%dB\n",
		status.WorkspacesBytes, status.SandboxBytes, status.TrashBytes, status.TrashFileCount, status.OrphanedDirCount, status.DiskFreeBytes)
	fmt.Printf("Auto-GC:      interval=%dm  ttl=%dh  idle_ttl=%dh  auto_cleanup_merged_pr=%v\n",
		status.Limits.AutoGCIntervalMinutes, status.Limits.WorkspaceTTLHours, status.Limits.WorkspaceIdleTTLHours, status.Limits.AutoCleanupMergedPR)
	if !status.LastGCAt.IsZero() {
		fmt.Printf("Last Auto-GC: %s\n", status.LastGCAt.Format(time.RFC3339))
	}
	return nil
}

func cmdSandboxList(args []string) error {
	fs := flag.NewFlagSet("sandbox list", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
	kind := fs.String("kind", "all", "filter by kind: all, session, or baseline")
	state := fs.String("state", "all", "filter by state: all, active, expired, merged, or idle")
	repo := fs.String("repo", "", "optional repository substring filter")
	includeDirty := fs.Bool("dirty", false, "probe git dirty/unpushed status")
	includeDisk := fs.Bool("disk", false, "measure per-workspace disk bytes")
	noWorkdirs := fs.Bool("no-workdirs", false, "omit RFC-0026 multi-repo workdirs")
	offset := fs.Int("offset", 0, "pagination offset")
	limit := fs.Int("limit", 50, "maximum workspaces to list (1..200)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	qs := url.Values{}
	qs.Set("kind", *kind)
	qs.Set("state", *state)
	if strings.TrimSpace(*repo) != "" {
		qs.Set("repo", strings.TrimSpace(*repo))
	}
	qs.Set("include_dirty", strconv.FormatBool(*includeDirty))
	qs.Set("include_disk", strconv.FormatBool(*includeDisk))
	qs.Set("include_workdirs", strconv.FormatBool(!*noWorkdirs))
	qs.Set("offset", strconv.Itoa(*offset))
	qs.Set("limit", strconv.Itoa(*limit))

	var raw []byte
	if dRaw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodGet, "/local/v1/sandbox/workspaces?"+qs.Encode(), nil); err != nil {
		return err
	} else if ok {
		raw = dRaw
	} else {
		mgr, err := openCLISandboxManager(*cfgPath)
		if err != nil {
			return err
		}
		res, err := mgr.List(context.Background(), tools.SandboxListRequest{
			Kind:            *kind,
			State:           *state,
			Repo:            strings.TrimSpace(*repo),
			Offset:          *offset,
			Limit:           *limit,
			IncludeDirty:    *includeDirty,
			IncludeWorkdirs: !*noWorkdirs,
			IncludeDisk:     *includeDisk,
		})
		if err != nil {
			return err
		}
		raw, err = json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
	}
	if *asJSON {
		_, _ = os.Stdout.Write(raw)
		if len(raw) == 0 || raw[len(raw)-1] != '\n' {
			fmt.Println()
		}
		return nil
	}
	var parsed struct {
		Workspaces      []agent.SandboxWorkspaceItem `json:"workspaces"`
		OrphanedDirs    []string                     `json:"orphaned_dirs"`
		TotalMatched    int                          `json:"total_matched"`
		ActiveSessions  int                          `json:"active_sessions"`
		ActiveBaselines int                          `json:"active_baselines"`
		MaxWorkspaces   int                          `json:"max_workspaces"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return err
	}
	fmt.Printf("Workspaces (%d shown / %d matched; active=%d/%d, baselines=%d, sessions=%d, orphans=%d)\n",
		len(parsed.Workspaces), parsed.TotalMatched, parsed.ActiveBaselines+parsed.ActiveSessions, parsed.MaxWorkspaces,
		parsed.ActiveBaselines, parsed.ActiveSessions, len(parsed.OrphanedDirs))
	for _, ws := range parsed.Workspaces {
		flags := []string{string(ws.Kind), string(ws.Mode)}
		if ws.Pinned {
			flags = append(flags, "pinned")
		}
		if ws.Expired {
			flags = append(flags, "expired")
		}
		if ws.PRNumber > 0 {
			flags = append(flags, fmt.Sprintf("PR#%d(%s)", ws.PRNumber, ws.PRState))
		}
		if ws.Dirty != nil && *ws.Dirty {
			flags = append(flags, "dirty")
		}
		if ws.RunningTask {
			flags = append(flags, "running")
		}
		fmt.Printf("  %-18s %-28s branch=%-20s idle=%.1fh [%s]\n",
			ws.ID, ws.Repo, ws.Branch, ws.IdleHours, strings.Join(flags, ","))
	}
	if len(parsed.OrphanedDirs) > 0 {
		fmt.Printf("Orphaned dirs: %s\n", strings.Join(parsed.OrphanedDirs, ", "))
	}
	return nil
}

func cmdSandboxCleanup(args []string) error {
	fs := flag.NewFlagSet("sandbox cleanup", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
	scope := fs.String("scope", "auto", "cleanup scope: auto, expired, merged, idle, clean, orphans, duplicates, or all")
	repo := fs.String("repo", "", "optional repository filter")
	checkRemotePR := fs.Bool("check-remote-pr", false, "query GitHub/GitLab API to reclaim externally merged PRs")
	force := fs.Bool("force", false, "force delete even if session workspaces are dirty")
	keepBranches := fs.Bool("keep-branches", false, "preserve local git feature branches")
	dryRun := fs.Bool("dry-run", false, "preview candidates without deleting")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	delBranches := !*keepBranches
	payload := map[string]any{
		"scope":           strings.ToLower(strings.TrimSpace(*scope)),
		"repo":            strings.TrimSpace(*repo),
		"force":           *force,
		"delete_branches": delBranches,
		"check_remote_pr": *checkRemotePR,
		"dry_run":         *dryRun,
	}
	var res agent.SandboxCleanupResult
	if raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodPost, "/local/v1/sandbox/cleanup", payload); err != nil {
		return err
	} else if ok {
		if *asJSON {
			_, _ = os.Stdout.Write(raw)
			if len(raw) == 0 || raw[len(raw)-1] != '\n' {
				fmt.Println()
			}
			return nil
		}
		if uErr := json.Unmarshal(raw, &res); uErr != nil {
			return uErr
		}
	} else {
		mgr, err := openCLISandboxManager(*cfgPath)
		if err != nil {
			return err
		}
		resAny, err := mgr.Cleanup(context.Background(), tools.SandboxCleanupRequest{
			Scope:          strings.ToLower(strings.TrimSpace(*scope)),
			Repo:           strings.TrimSpace(*repo),
			Force:          *force,
			DeleteBranches: delBranches,
			CheckRemotePR:  *checkRemotePR,
			DryRun:         *dryRun,
		})
		if err != nil {
			return err
		}
		var ok bool
		res, ok = resAny.(agent.SandboxCleanupResult)
		if !ok {
			return fmt.Errorf("unexpected cleanup payload type %T", resAny)
		}
		if *asJSON {
			return printSandboxJSON(res)
		}
	}
	fmt.Printf("Sandbox cleanup (%s, dry_run=%v): workspaces=%d workdirs=%d orphans=%d merged_detected=%d lru=%d reclaimed=%dB skipped=%d\n",
		res.Scope, res.DryRun, len(res.RemovedWorkspaces), len(res.RemovedWorkdirs),
		len(res.RemovedOrphans), len(res.MergedDetected), len(res.LRUEvicted), res.ReclaimedBytes, len(res.Skipped))
	return nil
}

func cmdSandboxDelete(args []string) error {
	fs := flag.NewFlagSet("sandbox delete", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
	force := fs.Bool("force", false, "force delete even if dirty")
	keepBranches := fs.Bool("keep-branches", false, "preserve local git feature branches")
	dryRun := fs.Bool("dry-run", false, "preview without deleting")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ids := fs.Args()
	if len(ids) == 0 {
		return fmt.Errorf("usage: graft-agent sandbox delete [--force] [--keep-branches] [--dry-run] <workspace_id|workdir_id> [id...]")
	}
	delBranches := !*keepBranches
	payload := map[string]any{
		"scope":           "explicit",
		"workspace_ids":   ids,
		"force":           *force,
		"delete_branches": delBranches,
		"dry_run":         *dryRun,
	}
	var res agent.SandboxCleanupResult
	if raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodPost, "/local/v1/sandbox/cleanup", payload); err != nil {
		return err
	} else if ok {
		if *asJSON {
			_, _ = os.Stdout.Write(raw)
			if len(raw) == 0 || raw[len(raw)-1] != '\n' {
				fmt.Println()
			}
			return nil
		}
		if uErr := json.Unmarshal(raw, &res); uErr != nil {
			return uErr
		}
	} else {
		mgr, err := openCLISandboxManager(*cfgPath)
		if err != nil {
			return err
		}
		resAny, err := mgr.Cleanup(context.Background(), tools.SandboxCleanupRequest{
			Scope:          "explicit",
			WorkspaceIDs:   ids,
			Force:          *force,
			DeleteBranches: delBranches,
			DryRun:         *dryRun,
		})
		if err != nil {
			return err
		}
		var ok bool
		res, ok = resAny.(agent.SandboxCleanupResult)
		if !ok {
			return fmt.Errorf("unexpected cleanup payload type %T", resAny)
		}
		if *asJSON {
			return printSandboxJSON(res)
		}
	}
	fmt.Printf("Deleted workspaces=%d workdirs=%d reclaimed=%dB skipped=%d (dry_run=%v)\n",
		len(res.RemovedWorkspaces), len(res.RemovedWorkdirs), res.ReclaimedBytes, len(res.Skipped), res.DryRun)
	for _, sk := range res.Skipped {
		fmt.Printf("  skipped %s: %s\n", sk.ID, sk.Reason)
	}
	return nil
}

func cmdSandboxPin(args []string, pinned bool) error {
	verb := "pin"
	if !pinned {
		verb = "unpin"
	}
	fs := flag.NewFlagSet("sandbox "+verb, flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: graft-agent sandbox %s <workspace_id|workdir_id>", verb)
	}
	id := strings.TrimSpace(fs.Arg(0))
	if raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodPost, "/local/v1/sandbox/workspaces/"+url.PathEscape(id)+"/pin", map[string]any{"pinned": pinned}); err != nil {
		return err
	} else if ok {
		if *asJSON {
			_, _ = os.Stdout.Write(raw)
			if len(raw) == 0 || raw[len(raw)-1] != '\n' {
				fmt.Println()
			}
			return nil
		}
		fmt.Printf("%s: pinned=%v\n", id, pinned)
		return nil
	}
	mgr, err := openCLISandboxManager(*cfgPath)
	if err != nil {
		return err
	}
	res, err := mgr.SetPinned(context.Background(), id, pinned)
	if err != nil {
		return err
	}
	if *asJSON {
		return printSandboxJSON(res)
	}
	fmt.Printf("%s: pinned=%v\n", id, pinned)
	return nil
}

func cmdSandboxExtendTTL(args []string) error {
	fs := flag.NewFlagSet("sandbox extend-ttl", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
	ttlStr := fs.String("ttl", "", "duration string (e.g. 24h, 72h)")
	ttlHours := fs.Int("ttl-hours", 0, "TTL hours from now (1..720)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: graft-agent sandbox extend-ttl [--ttl=24h | --ttl-hours=24] <workspace_id|workdir_id>")
	}
	id := strings.TrimSpace(fs.Arg(0))
	var dur time.Duration
	payload := map[string]any{}
	switch {
	case *ttlHours > 0:
		if *ttlHours > agent.MaxWorkspaceTTLHours {
			return fmt.Errorf("ttl-hours must be between 1 and %d", agent.MaxWorkspaceTTLHours)
		}
		dur = time.Duration(*ttlHours) * time.Hour
		payload["ttl_hours"] = *ttlHours
	case strings.TrimSpace(*ttlStr) != "":
		d, err := time.ParseDuration(strings.TrimSpace(*ttlStr))
		if err != nil || d <= 0 || d > time.Duration(agent.MaxWorkspaceTTLHours)*time.Hour {
			return fmt.Errorf("ttl must be a positive duration up to 720h")
		}
		dur = d
		payload["ttl"] = strings.TrimSpace(*ttlStr)
	default:
		dur = time.Duration(agent.DefaultWorkspaceTTLHours) * time.Hour
		payload["ttl_hours"] = agent.DefaultWorkspaceTTLHours
	}
	if raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodPost, "/local/v1/sandbox/workspaces/"+url.PathEscape(id)+"/ttl", payload); err != nil {
		return err
	} else if ok {
		if *asJSON {
			_, _ = os.Stdout.Write(raw)
			if len(raw) == 0 || raw[len(raw)-1] != '\n' {
				fmt.Println()
			}
			return nil
		}
		fmt.Printf("Extended TTL for %s by %s\n", id, dur)
		return nil
	}
	mgr, err := openCLISandboxManager(*cfgPath)
	if err != nil {
		return err
	}
	res, err := mgr.ExtendTTL(context.Background(), id, dur)
	if err != nil {
		return err
	}
	if *asJSON {
		return printSandboxJSON(res)
	}
	fmt.Printf("Extended TTL for %s by %s\n", id, dur)
	return nil
}

func cmdSandboxLimits(args []string) error {
	fs := flag.NewFlagSet("sandbox limits", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
	maxWS := fs.Int("max-workspaces", 0, "max active workspaces (1..512)")
	maxWD := fs.Int("max-workdirs", 0, "max active RFC-0026 workdirs (1..512)")
	wsTTL := fs.Int("workspace-ttl-hours", 0, "default session workspace TTL in hours (1..720)")
	idleTTL := fs.Int("workspace-idle-ttl-hours", 0, "idle auto-GC threshold in hours (1..720)")
	gcInterval := fs.Int("auto-gc-interval-minutes", 0, "auto-GC interval in minutes (1..1440)")
	autoMergedRaw := fs.String("auto-cleanup-merged-pr", "", "auto-cleanup clean workspaces after PR merge (true|false)")
	dryRun := fs.Bool("dry-run", false, "preview changes without saving")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	patch := tools.SandboxLimitsPatch{DryRun: *dryRun}
	body := map[string]any{"dry_run": *dryRun}
	hasMutation := false
	if *maxWS > 0 {
		v := *maxWS
		patch.MaxWorkspaces = &v
		body["max_workspaces"] = v
		hasMutation = true
	}
	if *maxWD > 0 {
		v := *maxWD
		patch.MaxWorkdirs = &v
		body["max_workdirs"] = v
		hasMutation = true
	}
	if *wsTTL > 0 {
		v := *wsTTL
		patch.WorkspaceTTLHours = &v
		body["workspace_ttl_hours"] = v
		hasMutation = true
	}
	if *idleTTL > 0 {
		v := *idleTTL
		patch.WorkspaceIdleTTLHours = &v
		body["workspace_idle_ttl_hours"] = v
		hasMutation = true
	}
	if *gcInterval > 0 {
		v := *gcInterval
		patch.AutoGCIntervalMinutes = &v
		body["auto_gc_interval_minutes"] = v
		hasMutation = true
	}
	if strings.TrimSpace(*autoMergedRaw) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(*autoMergedRaw))
		if err != nil {
			return fmt.Errorf("invalid --auto-cleanup-merged-pr value %q (expected true or false)", *autoMergedRaw)
		}
		patch.AutoCleanupMergedPR = &b
		body["auto_cleanup_merged_pr"] = b
		hasMutation = true
	}

	if !hasMutation {
		if raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodGet, "/local/v1/sandbox/limits", nil); err != nil {
			return err
		} else if ok {
			if *asJSON {
				_, _ = os.Stdout.Write(raw)
				if len(raw) == 0 || raw[len(raw)-1] != '\n' {
					fmt.Println()
				}
				return nil
			}
			var parsed struct {
				Limits agent.SandboxLimitsView `json:"limits"`
			}
			if uErr := json.Unmarshal(raw, &parsed); uErr != nil {
				return uErr
			}
			printSandboxLimitsView(parsed.Limits)
			return nil
		}
		mgr, err := openCLISandboxManager(*cfgPath)
		if err != nil {
			return err
		}
		res, err := mgr.GetLimits(context.Background())
		if err != nil {
			return err
		}
		if *asJSON {
			return printSandboxJSON(res)
		}
		if m, ok := res.(map[string]any); ok {
			if lim, ok := m["limits"].(agent.SandboxLimitsView); ok {
				printSandboxLimitsView(lim)
				return nil
			}
		}
		return printSandboxJSON(res)
	}

	if raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodPatch, "/local/v1/sandbox/limits", body); err != nil {
		return err
	} else if ok {
		if *asJSON {
			_, _ = os.Stdout.Write(raw)
			if len(raw) == 0 || raw[len(raw)-1] != '\n' {
				fmt.Println()
			}
			return nil
		}
		fmt.Println("Updated live daemon sandbox limits.")
		return nil
	}
	mgr, err := openCLISandboxManager(*cfgPath)
	if err != nil {
		return err
	}
	res, err := mgr.SetLimits(context.Background(), patch)
	if err != nil {
		return err
	}
	if *asJSON {
		return printSandboxJSON(res)
	}
	if *dryRun {
		fmt.Println("Dry-run sandbox limits preview:")
		if m, ok := res.(map[string]any); ok {
			if lim, ok := m["after"].(agent.SandboxLimitsView); ok {
				printSandboxLimitsView(lim)
				return nil
			}
		}
		return printSandboxJSON(res)
	}
	fmt.Println("Saved sandbox limits:")
	if m, ok := res.(map[string]any); ok {
		if lim, ok := m["limits"].(agent.SandboxLimitsView); ok {
			printSandboxLimitsView(lim)
			return nil
		}
	}
	return printSandboxJSON(res)
}

func printSandboxLimitsView(lim agent.SandboxLimitsView) {
	fmt.Printf("max_workspaces:           %d\n", lim.MaxWorkspaces)
	fmt.Printf("max_workdirs:             %d\n", lim.MaxWorkdirs)
	fmt.Printf("workspace_ttl_hours:      %d\n", lim.WorkspaceTTLHours)
	fmt.Printf("workspace_idle_ttl_hours: %d\n", lim.WorkspaceIdleTTLHours)
	fmt.Printf("auto_gc_interval_minutes: %d\n", lim.AutoGCIntervalMinutes)
	fmt.Printf("auto_cleanup_merged_pr:   %v\n", lim.AutoCleanupMergedPR)
}

func cmdSandboxTrash(args []string) error {
	action := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}
	fs := flag.NewFlagSet("sandbox trash", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
	dryRun := fs.Bool("dry-run", false, "preview trash purge without deleting")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	switch action {
	case "list", "ls":
		if raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodGet, "/local/v1/sandbox/trash", nil); err != nil {
			return err
		} else if ok {
			_, _ = os.Stdout.Write(raw)
			if len(raw) == 0 || raw[len(raw)-1] != '\n' {
				fmt.Println()
			}
			return nil
		}
		mgr, err := openCLISandboxManager(*cfgPath)
		if err != nil {
			return err
		}
		res, err := mgr.ListTrash(context.Background())
		if err != nil {
			return err
		}
		return printSandboxJSON(res)
	case "purge", "clear":
		if raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodPost, "/local/v1/sandbox/trash/purge", map[string]any{"dry_run": *dryRun}); err != nil {
			return err
		} else if ok {
			if *asJSON {
				_, _ = os.Stdout.Write(raw)
				if len(raw) == 0 || raw[len(raw)-1] != '\n' {
					fmt.Println()
				}
				return nil
			}
			fmt.Printf("Trash purge completed (dry_run=%v).\n", *dryRun)
			return nil
		}
		mgr, err := openCLISandboxManager(*cfgPath)
		if err != nil {
			return err
		}
		res, err := mgr.PurgeTrash(context.Background(), *dryRun)
		if err != nil {
			return err
		}
		if *asJSON {
			return printSandboxJSON(res)
		}
		if m, ok := res.(map[string]any); ok {
			purged, _ := m["purged_files"].([]string)
			reclaimed, _ := m["reclaimed_bytes"].(int64)
			fmt.Printf("Purged %d trash files (%d bytes, dry_run=%v)\n",
				len(purged), reclaimed, *dryRun)
			return nil
		}
		return printSandboxJSON(res)
	default:
		return fmt.Errorf("unknown sandbox trash action %q (expected list or purge)", action)
	}
}
